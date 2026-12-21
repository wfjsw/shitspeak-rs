//! `ServiceInbound`, sequential peer dispatch, and tag advertising for the
//! authentication-delegation transport.
//!
//! The S2S layer never interprets an authentication request or result. It
//! carries an opaque [`AuthDelegationRequest::payload`] and returns the
//! responder's opaque payload under one of four generic outcomes. The
//! authentication layer owns the payload schema.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use parking_lot::RwLock;
use prost::Message as _;
use scc::HashMap as SccMap;
use shitspeak_core::NodeIdentifier;
use shitspeak_s2s_transport::{MessageClass, ServiceLevel};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::{trace, warn};

use crate::application::config::AuthDelegationConfig;
use crate::application::error::ApplicationError;
use crate::application::proto::{
    self, AUTH_DELEGATION_SERVICE_TAG, AuthDelegationCapabilities, AuthDelegationKind,
    AuthDelegationReply, AuthDelegationRequest as PbAuthDelegationRequest,
    AuthDelegationResultKind,
};
use crate::overlay::{MemberStatus, OverlayInboundMessage, OverlayNetwork, ServiceInbound};
use crate::upper_layer_capabilities::{CapabilityEnvelopeError, UpperLayerCapabilityEnvelope};

pub const AUTH_DELEGATION_LEVEL: ServiceLevel = ServiceLevel::ReliableLowLatency;
pub const AUTH_DELEGATION_CLASS: MessageClass = MessageClass::Control;

/// Extra caller-side wait after the receiver's own attempt deadline. The
/// receiver stops its authenticator at the request deadline before this grace
/// expires, so the caller never starts the next peer while the previous one
/// can still be authenticating.
pub const AUTH_DELEGATION_RESPONSE_GRACE: Duration = Duration::from_secs(1);
const CAPABILITY_PUBLISH_INTERVAL: Duration = Duration::from_secs(5);

/// Opaque authentication request forwarded to one peer at a time.
#[derive(Clone)]
pub struct AuthDelegationRequest {
    payload: Bytes,
    delegate_tag: String,
}

impl AuthDelegationRequest {
    pub fn new(payload: Bytes, delegate_tag: impl Into<String>) -> Self {
        Self {
            payload,
            delegate_tag: delegate_tag.into(),
        }
    }

    pub fn payload(&self) -> &Bytes {
        &self.payload
    }

    pub fn delegate_tag(&self) -> &str {
        &self.delegate_tag
    }
}

/// Receiver-side result classification plus the unchanged opaque payload.
#[derive(Debug, Clone)]
pub enum AuthDelegationResponse {
    Authenticated(Bytes),
    Rejected(Bytes),
    RetryLater(Bytes),
}

/// Result of a complete sequential delegation run.
#[derive(Debug, Clone)]
pub enum AuthDelegationOutcome {
    Authenticated(Bytes),
    Rejected(Bytes),
    /// Every peer was unavailable or returned a transient failure. The payload
    /// is the last transient rejection, or the caller's fallback unchanged.
    RetryLater(Bytes),
}

/// Receiver-side opaque authenticator adapter.
#[async_trait]
pub trait AuthDelegationResponder: Send + Sync + 'static {
    async fn authenticate(&self, payload: Bytes) -> AuthDelegationResponse;
}

/// Send-only transport, kept behind a trait for service tests.
#[async_trait]
pub trait AuthDelegationTransport: Send + Sync + 'static {
    async fn send_unicast(&self, dst: NodeIdentifier, body: Bytes) -> Result<(), ApplicationError>;
}

struct OverlayAuthDelegationTransport {
    overlay: OverlayNetwork,
}

#[async_trait]
impl AuthDelegationTransport for OverlayAuthDelegationTransport {
    async fn send_unicast(&self, dst: NodeIdentifier, body: Bytes) -> Result<(), ApplicationError> {
        self.overlay
            .send_unicast(
                dst,
                AUTH_DELEGATION_SERVICE_TAG,
                AUTH_DELEGATION_LEVEL,
                AUTH_DELEGATION_CLASS,
                body,
            )
            .await?;
        Ok(())
    }
}

type ResponderSlot = Arc<RwLock<Option<Arc<dyn AuthDelegationResponder>>>>;
type PendingReply = Result<AuthDelegationOutcome, ApplicationError>;
type PendingEntry = (NodeIdentifier, oneshot::Sender<PendingReply>);

struct IncomingRequest {
    request_id: u64,
    payload: Bytes,
    requester_tag: String,
    attempt_timeout: Duration,
}

struct AuthDelegationDelivery {
    from: NodeIdentifier,
    envelope: proto::AuthDelegationEnvelope,
}

pub struct AuthDelegationService {
    overlay: Option<OverlayNetwork>,
    transport: Arc<dyn AuthDelegationTransport>,
    local_tag: Option<String>,
    accepting_tag: Option<String>,
    request_timeout: Duration,
    inbox_tx: mpsc::UnboundedSender<AuthDelegationDelivery>,
    responder: ResponderSlot,
    pending: Arc<SccMap<u64, PendingEntry>>,
    next_request_id: AtomicU64,
}

impl AuthDelegationService {
    pub fn new(
        overlay: OverlayNetwork,
        config: AuthDelegationConfig,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        let transport: Arc<dyn AuthDelegationTransport> =
            Arc::new(OverlayAuthDelegationTransport {
                overlay: overlay.clone(),
            });
        let local_tag = (!config.tag().trim().is_empty()).then(|| config.tag().to_owned());
        let accepting_tag = config
            .accepts_delegation()
            .then(|| local_tag.clone())
            .flatten();
        if let Some(tag) = accepting_tag.clone() {
            spawn_capability_publisher(overlay.clone(), tag, shutdown.clone());
        }
        Self::new_inner(
            Some(overlay),
            transport,
            local_tag,
            accepting_tag,
            config.request_timeout(),
            shutdown,
        )
    }

    fn new_inner(
        overlay: Option<OverlayNetwork>,
        transport: Arc<dyn AuthDelegationTransport>,
        local_tag: Option<String>,
        accepting_tag: Option<String>,
        request_timeout: Duration,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        let (inbox_tx, inbox_rx) = mpsc::unbounded_channel();
        let responder: ResponderSlot = Arc::new(RwLock::new(None));
        let pending: Arc<SccMap<u64, PendingEntry>> = Arc::new(SccMap::default());
        let service = Arc::new(Self {
            overlay,
            transport: transport.clone(),
            local_tag,
            accepting_tag: accepting_tag.clone(),
            request_timeout,
            inbox_tx,
            responder: responder.clone(),
            pending: pending.clone(),
            next_request_id: AtomicU64::new(1),
        });
        spawn_dispatch_task(
            inbox_rx,
            shutdown,
            transport,
            accepting_tag,
            request_timeout,
            responder,
            pending,
        );
        service
    }

    #[cfg(test)]
    fn new_for_test(
        transport: Arc<dyn AuthDelegationTransport>,
        local_tag: Option<&str>,
        accepting: bool,
        request_timeout: Duration,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        let local_tag = local_tag.map(ToOwned::to_owned);
        let accepting_tag = accepting.then(|| local_tag.clone()).flatten();
        Self::new_inner(
            None,
            transport,
            local_tag,
            accepting_tag,
            request_timeout,
            shutdown,
        )
    }

    pub fn inbound_handler(&self) -> Arc<dyn ServiceInbound> {
        Arc::new(AuthDelegationInbound {
            inbox_tx: self.inbox_tx.clone(),
        })
    }

    pub fn set_responder(&self, responder: Arc<dyn AuthDelegationResponder>) {
        *self.responder.write() = Some(responder);
    }

    pub fn clear_responder(&self) {
        *self.responder.write() = None;
    }

    pub fn is_accepting(&self) -> bool {
        self.accepting_tag.is_some()
    }

    pub fn tag(&self) -> Option<&str> {
        self.local_tag.as_deref()
    }

    pub fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Peers accepting this node's configured S2S accept tag. Sorted by node id
    /// by the membership view.
    pub fn eligible_peers(&self) -> Vec<NodeIdentifier> {
        self.local_tag
            .as_deref()
            .map(|tag| self.eligible_peers_for_tag(tag))
            .unwrap_or_default()
    }

    /// Peers that accept the exact delegate tag supplied by the auth layer.
    pub fn eligible_peers_for_tag(&self, delegate_tag: &str) -> Vec<NodeIdentifier> {
        let Some(overlay) = self.overlay.as_ref() else {
            return Vec::new();
        };
        if delegate_tag.trim().is_empty() {
            return Vec::new();
        }
        let local_node = overlay.local_node_id();
        overlay
            .members()
            .into_iter()
            .filter(|member| member.node_id() != local_node)
            .filter(|member| member.status() == MemberStatus::Alive)
            .filter(|member| {
                advertised_auth_delegation_tag(member.upper_layer_capabilities()).as_deref()
                    == Some(delegate_tag)
            })
            .filter(|member| {
                overlay
                    .route_to(member.node_id(), ServiceLevel::Reliable)
                    .is_some()
            })
            .map(|member| member.node_id())
            .collect()
    }

    /// Try matching peers strictly one at a time. Success and definitive
    /// rejection return immediately; unavailable peers and transient results
    /// advance to the next peer only after the previous attempt has finished.
    pub async fn authenticate_with_fallback(
        self: &Arc<Self>,
        request: AuthDelegationRequest,
        fallback: Bytes,
    ) -> AuthDelegationOutcome {
        let peers = self.eligible_peers_for_tag(request.delegate_tag());
        self.authenticate_with_peers(peers, request, fallback).await
    }

    async fn authenticate_with_peers(
        self: &Arc<Self>,
        peers: Vec<NodeIdentifier>,
        request: AuthDelegationRequest,
        mut fallback: Bytes,
    ) -> AuthDelegationOutcome {
        for peer in peers {
            match self
                .dispatch_request(peer, request.clone(), self.request_timeout)
                .await
            {
                Ok(AuthDelegationOutcome::Authenticated(payload)) => {
                    return AuthDelegationOutcome::Authenticated(payload);
                }
                Ok(AuthDelegationOutcome::Rejected(payload)) => {
                    return AuthDelegationOutcome::Rejected(payload);
                }
                Ok(AuthDelegationOutcome::RetryLater(payload)) => {
                    warn!(
                        peer,
                        "delegated authentication attempt failed transiently; trying next peer"
                    );
                    fallback = payload;
                }
                Err(error) => {
                    warn!(
                        %error,
                        peer,
                        "delegated authentication attempt unavailable; trying next peer"
                    );
                }
            }
        }
        AuthDelegationOutcome::RetryLater(fallback)
    }

    async fn dispatch_request(
        &self,
        peer: NodeIdentifier,
        request: AuthDelegationRequest,
        timeout: Duration,
    ) -> PendingReply {
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let requester_tag = request.delegate_tag.clone();
        let attempt_timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        let envelope = proto::AuthDelegationEnvelope {
            kind: Some(AuthDelegationKind::Request(PbAuthDelegationRequest {
                request_id,
                payload: request.payload,
                requester_tag,
                attempt_timeout_ms,
            })),
        };
        let bytes = proto::encode_auth_delegation(&envelope)?;

        let (tx, rx) = oneshot::channel();
        let _ = self.pending.insert_async(request_id, (peer, tx)).await;
        let guard = PendingGuard {
            pending: Arc::clone(&self.pending),
            request_id,
            armed: true,
        };

        if let Err(error) = self.transport.send_unicast(peer, bytes).await {
            drop(guard);
            return Err(error);
        }

        let response_wait = timeout.saturating_add(AUTH_DELEGATION_RESPONSE_GRACE);
        match tokio::time::timeout(response_wait, rx).await {
            Ok(Ok(result)) => {
                let mut guard = guard;
                guard.armed = false;
                result
            }
            Ok(Err(_)) => {
                drop(guard);
                Err(ApplicationError::Unavailable)
            }
            Err(_) => {
                drop(guard);
                Err(ApplicationError::Timeout)
            }
        }
    }
}

struct PendingGuard {
    pending: Arc<SccMap<u64, PendingEntry>>,
    request_id: u64,
    armed: bool,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if self.armed {
            self.pending.remove_sync(&self.request_id);
        }
    }
}

struct AuthDelegationInbound {
    inbox_tx: mpsc::UnboundedSender<AuthDelegationDelivery>,
}

impl ServiceInbound for AuthDelegationInbound {
    fn handle(&self, msg: OverlayInboundMessage) {
        match proto::decode_auth_delegation(&msg.body) {
            Ok(envelope) => {
                let _ = self.inbox_tx.send(AuthDelegationDelivery {
                    from: msg.from,
                    envelope,
                });
            }
            Err(error) => {
                trace!(%error, from = %msg.from, "auth_delegation: decode failed");
            }
        }
    }
}

fn spawn_dispatch_task(
    mut rx: mpsc::UnboundedReceiver<AuthDelegationDelivery>,
    shutdown: CancellationToken,
    transport: Arc<dyn AuthDelegationTransport>,
    accepting_tag: Option<String>,
    service_timeout: Duration,
    responder: ResponderSlot,
    pending: Arc<SccMap<u64, PendingEntry>>,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                next = rx.recv() => {
                    let Some(delivery) = next else { return };
                    let AuthDelegationDelivery { from, envelope } = delivery;
                    let Some(kind) = envelope.kind else {
                        trace!(from = %from, "auth_delegation: empty envelope; dropping");
                        continue;
                    };
                    match kind {
                        AuthDelegationKind::Request(req) => {
                            let request = IncomingRequest {
                                request_id: req.request_id,
                                payload: req.payload,
                                requester_tag: req.requester_tag,
                                attempt_timeout: Duration::from_millis(req.attempt_timeout_ms.max(1)),
                            };
                            tokio::spawn(handle_request(
                                transport.clone(),
                                responder.clone(),
                                accepting_tag.clone(),
                                service_timeout,
                                from,
                                request,
                            ));
                        }
                        AuthDelegationKind::Reply(reply) => {
                            handle_reply(&pending, from, reply);
                        }
                    }
                }
            }
        }
    });
}

async fn handle_request(
    transport: Arc<dyn AuthDelegationTransport>,
    responder_slot: ResponderSlot,
    accepting_tag: Option<String>,
    service_timeout: Duration,
    from: NodeIdentifier,
    req: IncomingRequest,
) {
    let Some(requester_tag) = accepting_tag.as_deref() else {
        send_reply(&transport, from, unavailable_reply(req.request_id)).await;
        return;
    };
    if req.requester_tag != requester_tag || req.requester_tag.is_empty() {
        trace!(
            from = %from,
            request_id = req.request_id,
            "auth_delegation: requester tag does not match"
        );
        send_reply(&transport, from, unavailable_reply(req.request_id)).await;
        return;
    }
    let responder = responder_slot.read().clone();
    let Some(responder) = responder else {
        trace!(from = %from, request_id = req.request_id, "auth_delegation: no responder installed");
        send_reply(&transport, from, unavailable_reply(req.request_id)).await;
        return;
    };

    let attempt_timeout = req.attempt_timeout.min(service_timeout);
    let response =
        match tokio::time::timeout(attempt_timeout, responder.authenticate(req.payload)).await {
            Ok(response) => response,
            Err(_) => AuthDelegationResponse::RetryLater(Bytes::new()),
        };
    let (result_kind, payload) = match response {
        AuthDelegationResponse::Authenticated(payload) => {
            (AuthDelegationResultKind::Authenticated, payload)
        }
        AuthDelegationResponse::Rejected(payload) => (AuthDelegationResultKind::Rejected, payload),
        AuthDelegationResponse::RetryLater(payload) => {
            (AuthDelegationResultKind::RetryLater, payload)
        }
    };
    let reply = AuthDelegationReply {
        request_id: req.request_id,
        result_kind: result_kind as i32,
        payload,
    };
    send_reply(&transport, from, reply).await;
}

fn unavailable_reply(request_id: u64) -> AuthDelegationReply {
    AuthDelegationReply {
        request_id,
        result_kind: AuthDelegationResultKind::Unavailable as i32,
        payload: Bytes::new(),
    }
}

async fn send_reply(
    transport: &Arc<dyn AuthDelegationTransport>,
    dst: NodeIdentifier,
    reply: AuthDelegationReply,
) {
    let envelope = proto::AuthDelegationEnvelope {
        kind: Some(AuthDelegationKind::Reply(reply.clone())),
    };
    let bytes = match proto::encode_auth_delegation(&envelope) {
        Ok(bytes) => bytes,
        Err(error) => {
            trace!(%error, request_id = reply.request_id, "auth_delegation: encode reply failed");
            return;
        }
    };
    if let Err(error) = transport.send_unicast(dst, bytes).await {
        trace!(%error, request_id = reply.request_id, dst = %dst, "auth_delegation: reply unicast failed");
    }
}

fn handle_reply(
    pending: &Arc<SccMap<u64, PendingEntry>>,
    from: NodeIdentifier,
    reply: AuthDelegationReply,
) {
    let Some((_, (expected_peer, tx))) = pending.remove_sync(&reply.request_id) else {
        trace!(from = %from, request_id = reply.request_id, "auth_delegation: orphan reply");
        return;
    };
    let result = if expected_peer == from {
        reply_to_outcome(reply)
    } else {
        Err(ApplicationError::InvalidEnvelope(
            "auth_delegation reply came from an unexpected peer",
        ))
    };
    let _ = tx.send(result);
}

fn reply_to_outcome(reply: AuthDelegationReply) -> PendingReply {
    match AuthDelegationResultKind::try_from(reply.result_kind) {
        Ok(AuthDelegationResultKind::Authenticated) => {
            Ok(AuthDelegationOutcome::Authenticated(reply.payload))
        }
        Ok(AuthDelegationResultKind::Rejected) => {
            Ok(AuthDelegationOutcome::Rejected(reply.payload))
        }
        Ok(AuthDelegationResultKind::RetryLater) => {
            Ok(AuthDelegationOutcome::RetryLater(reply.payload))
        }
        Ok(AuthDelegationResultKind::Unavailable) => Err(ApplicationError::Unavailable),
        Ok(AuthDelegationResultKind::Unspecified) | Err(_) => Err(
            ApplicationError::InvalidEnvelope("invalid auth_delegation result kind"),
        ),
    }
}

pub(crate) fn merge_auth_delegation_capabilities(
    existing: Option<&[u8]>,
    tag: &str,
) -> Result<Option<Vec<u8>>, CapabilityEnvelopeError> {
    let Some(existing) = existing else {
        // Replication owns the envelope's lifetime; wait for it so an
        // authentication-only envelope does not mask replication capability.
        return Ok(None);
    };
    let mut envelope = UpperLayerCapabilityEnvelope::decode(existing)?;
    let capabilities = AuthDelegationCapabilities {
        tag: tag.to_owned(),
    };
    envelope.insert(AUTH_DELEGATION_SERVICE_TAG, capabilities.encode_to_vec())?;
    envelope.encode().map(Some)
}

pub(crate) fn advertised_auth_delegation_tag(
    upper_layer_capabilities: Option<&[u8]>,
) -> Option<String> {
    let envelope = UpperLayerCapabilityEnvelope::decode(upper_layer_capabilities?).ok()?;
    let payload = envelope.get(AUTH_DELEGATION_SERVICE_TAG)?;
    let capabilities = AuthDelegationCapabilities::decode(payload).ok()?;
    (!capabilities.tag.trim().is_empty()).then_some(capabilities.tag)
}

fn spawn_capability_publisher(overlay: OverlayNetwork, tag: String, shutdown: CancellationToken) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(CAPABILITY_PUBLISH_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = interval.tick() => {}
            }
            if let Err(error) = overlay.modify_upper_layer_capabilities(|current| {
                merge_auth_delegation_capabilities(current, &tag)
            }) {
                warn!(
                    ?error,
                    "refusing to replace malformed local upper-layer capabilities"
                );
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use parking_lot::Mutex;

    use super::*;

    const OTHER_SERVICE_TAG: u32 = 17;

    #[test]
    fn capability_merge_only_advertises_on_an_existing_envelope() {
        assert_eq!(
            merge_auth_delegation_capabilities(None, "region-a").unwrap(),
            None
        );
        let other = {
            let mut envelope = UpperLayerCapabilityEnvelope::new();
            envelope.insert(OTHER_SERVICE_TAG, vec![7, 8]).unwrap();
            envelope.encode().unwrap()
        };
        let merged = merge_auth_delegation_capabilities(Some(&other), "region-a")
            .unwrap()
            .unwrap();
        assert_eq!(
            advertised_auth_delegation_tag(Some(&merged)).as_deref(),
            Some("region-a")
        );
        let decoded = UpperLayerCapabilityEnvelope::decode(&merged).unwrap();
        assert_eq!(decoded.get(OTHER_SERVICE_TAG), Some(&[7, 8][..]));
        assert_eq!(advertised_auth_delegation_tag(None), None);
        assert_eq!(advertised_auth_delegation_tag(Some(&[0xff, 0xff])), None);
        assert_eq!(advertised_auth_delegation_tag(Some(&other)), None);
    }

    struct RecordingTransport {
        sent: Mutex<Vec<(NodeIdentifier, Bytes)>>,
    }

    #[async_trait]
    impl AuthDelegationTransport for RecordingTransport {
        async fn send_unicast(
            &self,
            dst: NodeIdentifier,
            body: Bytes,
        ) -> Result<(), ApplicationError> {
            self.sent.lock().push((dst, body));
            Ok(())
        }
    }

    struct CountingResponder {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl AuthDelegationResponder for CountingResponder {
        async fn authenticate(&self, _payload: Bytes) -> AuthDelegationResponse {
            self.calls.fetch_add(1, Ordering::SeqCst);
            AuthDelegationResponse::Authenticated(Bytes::from_static(b"ok"))
        }
    }

    #[tokio::test]
    async fn receiver_accepts_only_its_own_tag() {
        let transport = Arc::new(RecordingTransport {
            sent: Mutex::new(Vec::new()),
        });
        let responder = Arc::new(CountingResponder {
            calls: AtomicUsize::new(0),
        });
        let service = AuthDelegationService::new_for_test(
            transport.clone(),
            Some("region-a"),
            true,
            Duration::from_secs(1),
            CancellationToken::new(),
        );
        service.set_responder(responder.clone());
        let handler = service.inbound_handler();

        let send_inbound = |request_id: u64, tag: &'static str| {
            let envelope = proto::AuthDelegationEnvelope {
                kind: Some(AuthDelegationKind::Request(PbAuthDelegationRequest {
                    request_id,
                    payload: Bytes::from_static(b"auth-input"),
                    requester_tag: tag.to_owned(),
                    attempt_timeout_ms: 5000,
                })),
            };
            let bytes = proto::encode_auth_delegation(&envelope).unwrap();
            handler.handle(OverlayInboundMessage::new(
                2,
                AUTH_DELEGATION_LEVEL,
                AUTH_DELEGATION_CLASS,
                bytes,
            ));
        };

        send_inbound(7, "region-b");
        tokio::time::timeout(Duration::from_secs(1), async {
            while transport.sent.lock().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("mismatched tag receives an unavailable reply");
        let (dst, body) = transport.sent.lock()[0].clone();
        assert_eq!(dst, 2);
        let Some(AuthDelegationKind::Reply(reply)) =
            proto::decode_auth_delegation(&body).unwrap().kind
        else {
            panic!("expected reply envelope");
        };
        assert_eq!(reply.request_id, 7);
        assert_eq!(
            reply.result_kind,
            AuthDelegationResultKind::Unavailable as i32
        );
        assert_eq!(responder.calls.load(Ordering::SeqCst), 0);

        send_inbound(8, "region-a");
        tokio::time::timeout(Duration::from_secs(1), async {
            while transport.sent.lock().len() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("matching tag receives an authenticated reply");
        let Some(AuthDelegationKind::Reply(reply)) =
            proto::decode_auth_delegation(&transport.sent.lock()[1].1)
                .unwrap()
                .kind
        else {
            panic!("expected reply envelope");
        };
        assert_eq!(reply.request_id, 8);
        assert_eq!(
            reply.result_kind,
            AuthDelegationResultKind::Authenticated as i32
        );
        assert_eq!(reply.payload, Bytes::from_static(b"ok"));
        assert_eq!(responder.calls.load(Ordering::SeqCst), 1);
    }

    struct FakeTransport {
        replies: Mutex<VecDeque<(AuthDelegationResultKind, Bytes)>>,
        sent: Mutex<Vec<NodeIdentifier>>,
        in_flight: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
        handler: Mutex<Option<Arc<dyn ServiceInbound>>>,
    }

    #[async_trait]
    impl AuthDelegationTransport for FakeTransport {
        async fn send_unicast(
            &self,
            dst: NodeIdentifier,
            body: Bytes,
        ) -> Result<(), ApplicationError> {
            let envelope = proto::decode_auth_delegation(&body)?;
            let Some(AuthDelegationKind::Request(request)) = envelope.kind else {
                return Ok(());
            };
            self.sent.lock().push(dst);
            let (result_kind, payload) = self.replies.lock().pop_front().expect("scripted reply");
            let in_flight = Arc::clone(&self.in_flight);
            in_flight.fetch_add(1, Ordering::SeqCst);
            let current = in_flight.load(Ordering::SeqCst);
            self.max_in_flight.fetch_max(current, Ordering::SeqCst);
            let handler = self.handler.lock().clone().expect("inbound handler");
            let request_id = request.request_id;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(5)).await;
                in_flight.fetch_sub(1, Ordering::SeqCst);
                let envelope = proto::AuthDelegationEnvelope {
                    kind: Some(AuthDelegationKind::Reply(AuthDelegationReply {
                        request_id,
                        result_kind: result_kind as i32,
                        payload,
                    })),
                };
                let bytes = proto::encode_auth_delegation(&envelope).unwrap();
                handler.handle(OverlayInboundMessage::new(
                    dst,
                    AUTH_DELEGATION_LEVEL,
                    AUTH_DELEGATION_CLASS,
                    bytes,
                ));
            });
            Ok(())
        }
    }

    fn fake_transport(
        replies: impl IntoIterator<Item = (AuthDelegationResultKind, Bytes)>,
    ) -> Arc<FakeTransport> {
        Arc::new(FakeTransport {
            replies: Mutex::new(VecDeque::from_iter(replies)),
            sent: Mutex::new(Vec::new()),
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_in_flight: Arc::new(AtomicUsize::new(0)),
            handler: Mutex::new(None),
        })
    }

    #[tokio::test]
    async fn peers_are_attempted_strictly_one_at_a_time_and_stop_at_success() {
        let transport = fake_transport([
            (
                AuthDelegationResultKind::RetryLater,
                Bytes::from_static(b"retry"),
            ),
            (
                AuthDelegationResultKind::Authenticated,
                Bytes::from_static(b"success"),
            ),
        ]);
        let service = AuthDelegationService::new_for_test(
            transport.clone(),
            Some("region-a"),
            true,
            Duration::from_secs(1),
            CancellationToken::new(),
        );
        *transport.handler.lock() = Some(service.inbound_handler());

        let outcome = service
            .authenticate_with_peers(
                vec![2, 3, 4],
                AuthDelegationRequest::new(Bytes::from_static(b"request"), "region-a"),
                Bytes::from_static(b"local-retry"),
            )
            .await;
        assert!(matches!(
            outcome,
            AuthDelegationOutcome::Authenticated(payload) if payload == Bytes::from_static(b"success")
        ));
        assert_eq!(*transport.sent.lock(), vec![2, 3]);
        assert_eq!(transport.max_in_flight.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn definitive_rejection_is_returned_unchanged_without_trying_later_peers() {
        let transport = fake_transport([(
            AuthDelegationResultKind::Rejected,
            Bytes::from_static(b"wrong-password"),
        )]);
        let service = AuthDelegationService::new_for_test(
            transport.clone(),
            Some("region-a"),
            true,
            Duration::from_secs(1),
            CancellationToken::new(),
        );
        *transport.handler.lock() = Some(service.inbound_handler());

        let outcome = service
            .authenticate_with_peers(
                vec![2, 3, 4],
                AuthDelegationRequest::new(Bytes::from_static(b"request"), "region-a"),
                Bytes::from_static(b"local-retry"),
            )
            .await;
        assert!(matches!(
            outcome,
            AuthDelegationOutcome::Rejected(payload) if payload == Bytes::from_static(b"wrong-password")
        ));
        assert_eq!(*transport.sent.lock(), vec![2]);
    }

    #[tokio::test]
    async fn exhausted_retries_return_the_last_peer_payload_or_the_local_fallback() {
        let transport = fake_transport([
            (
                AuthDelegationResultKind::RetryLater,
                Bytes::from_static(b"first-retry"),
            ),
            (
                AuthDelegationResultKind::RetryLater,
                Bytes::from_static(b"peer-retry"),
            ),
        ]);
        let service = AuthDelegationService::new_for_test(
            transport.clone(),
            Some("region-a"),
            true,
            Duration::from_secs(1),
            CancellationToken::new(),
        );
        *transport.handler.lock() = Some(service.inbound_handler());

        let outcome = service
            .authenticate_with_peers(
                vec![2, 3],
                AuthDelegationRequest::new(Bytes::from_static(b"request"), "region-a"),
                Bytes::from_static(b"local-retry"),
            )
            .await;
        assert!(matches!(
            outcome,
            AuthDelegationOutcome::RetryLater(payload) if payload == Bytes::from_static(b"peer-retry")
        ));
        assert_eq!(*transport.sent.lock(), vec![2, 3]);

        let outcome = service
            .authenticate_with_peers(
                Vec::new(),
                AuthDelegationRequest::new(Bytes::from_static(b"request"), "region-a"),
                Bytes::from_static(b"local-retry"),
            )
            .await;
        assert!(matches!(
            outcome,
            AuthDelegationOutcome::RetryLater(payload) if payload == Bytes::from_static(b"local-retry")
        ));
    }
}
