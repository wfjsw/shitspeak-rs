//! Application-layer (L3) services on top of the L2 [overlay].
//!
//! Services live here, each registered against a distinct overlay
//! `service_tag`:
//!
//! * **Authentication delegation** ([`AUTH_DELEGATION_SERVICE_TAG`] = 9) —
//!   opt-in request/reply RPC that forwards an opaque authentication payload
//!   to same-tagged peers strictly one at a time. The S2S layer only tracks
//!   generic success/rejection/retry/unavailable outcomes and never parses
//!   authentication data.
//!
//! * **Moderation** ([`MODERATION_SERVICE_TAG`] = 2) — fire-and-forget
//!   RPC that ships a moderator's intent from the originating node to
//!   the owner of the target client. The owner applies the mutation
//!   through its existing `GlobalStateWriteGuard` path; the resulting
//!   delta propagates back to every node via owner-scoped replication
//!   (handled at L3 by [`crate::replications`]).
//!
//! * **Voice** ([`VOICE_SERVICE_TAG`] = 3) — broadcast (default) or
//!   targeted (opt-in) cross-node fan-out of voice frames. Receivers
//!   never decode the audio payload; they reorder by sender session
//!   and hand the bytes straight to local per-client encryption +
//!   send. Reorder caps and deadlines are operator-tunable.
//!
//! ## Lifecycle
//!
//! [`ApplicationLayer::new`] registers the `ServiceInbound` handlers
//! against the overlay's `ServiceRegistry` and spawns the per-service
//! dispatch tasks. [`ApplicationLayer::shutdown`] cancels every task
//! via the shared cancellation token and unregisters the tags.
//!
//! [overlay]: crate::overlay

pub mod auth_delegation;
pub mod config;
pub mod error;
pub mod gateway;
pub mod moderation;
pub mod plugin_data;
pub mod proto;
pub mod text_message;
pub mod user_stats;
pub mod voice;

use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use tokio_util::sync::CancellationToken;

use crate::overlay::OverlayNetwork;

pub use auth_delegation::{
    AUTH_DELEGATION_RESPONSE_GRACE, AuthDelegationOutcome, AuthDelegationRequest,
    AuthDelegationResponder, AuthDelegationResponse, AuthDelegationService,
};
pub use config::{ApplicationConfig, AuthDelegationConfig, DeliveryStrategy, VoiceConfig};
pub use error::ApplicationError;
pub use moderation::ModerationService;
pub use plugin_data::PluginDataService;
pub use proto::{
    AUTH_DELEGATION_SERVICE_TAG, MODERATION_SERVICE_TAG, PLUGIN_DATA_SERVICE_TAG,
    TEXT_MESSAGE_SERVICE_TAG, USER_STATS_SERVICE_TAG, VOICE_PATH_FEEDBACK_SERVICE_TAG,
    VOICE_REPAIR_SERVICE_TAG, VOICE_SERVICE_TAG,
};
pub use text_message::TextMessageService;
pub use user_stats::UserStatsService;
pub use voice::VoiceService;

/// Public entry-point for the L3 application layer. Cheap to clone —
/// internally an `Arc`.
#[derive(Clone)]
pub struct ApplicationLayer {
    inner: Arc<ApplicationInner>,
}

struct ApplicationInner {
    overlay: OverlayNetwork,
    auth_delegation: Arc<AuthDelegationService>,
    moderation: Arc<ModerationService>,
    plugin_data: Arc<PluginDataService>,
    text_message: Arc<TextMessageService>,
    user_stats: Arc<UserStatsService>,
    voice: Arc<VoiceService>,
    shutdown: CancellationToken,
}

impl ApplicationLayer {
    /// Build the application layer on top of an already-started overlay.
    /// Spawns per-service dispatch tasks and registers the L3 handlers.
    pub fn new(overlay: OverlayNetwork, cfg: ApplicationConfig) -> Arc<Self> {
        Self::new_with_capacity_source(overlay, cfg, Arc::new(AtomicU64::new(5_000)))
    }

    /// Build the application layer with a live source for adaptive voice
    /// capacity. The current value is consulted when voice work is admitted,
    /// so runtime capacity updates apply without rebuilding the layer.
    pub fn new_with_capacity_source(
        overlay: OverlayNetwork,
        cfg: ApplicationConfig,
        max_users: Arc<AtomicU64>,
    ) -> Arc<Self> {
        let shutdown = CancellationToken::new();
        let auth_delegation_enabled = cfg.auth_delegation().accepts_delegation();
        let auth_delegation = AuthDelegationService::new(
            overlay.clone(),
            cfg.auth_delegation().clone(),
            shutdown.child_token(),
        );
        let moderation = ModerationService::new(overlay.clone(), shutdown.child_token());
        let plugin_data = PluginDataService::new(overlay.clone(), shutdown.child_token());
        let text_message = TextMessageService::new(overlay.clone(), shutdown.child_token());
        let user_stats = UserStatsService::new(overlay.clone(), shutdown.child_token());
        let voice = VoiceService::new_with_capacity_source(
            overlay.clone(),
            cfg.voice,
            shutdown.child_token(),
            max_users,
        );

        if auth_delegation_enabled {
            overlay.register_service(
                AUTH_DELEGATION_SERVICE_TAG,
                auth_delegation.inbound_handler(),
            );
        }
        overlay.register_service(MODERATION_SERVICE_TAG, moderation.inbound_handler());
        overlay.register_service(PLUGIN_DATA_SERVICE_TAG, plugin_data.inbound_handler());
        overlay.register_service(TEXT_MESSAGE_SERVICE_TAG, text_message.inbound_handler());
        overlay.register_service(USER_STATS_SERVICE_TAG, user_stats.inbound_handler());
        overlay.register_service(VOICE_SERVICE_TAG, voice.inbound_handler());
        overlay.register_service(VOICE_REPAIR_SERVICE_TAG, voice.repair_inbound_handler());
        overlay.register_service(
            VOICE_PATH_FEEDBACK_SERVICE_TAG,
            voice.path_feedback_inbound_handler(),
        );

        let inner = Arc::new(ApplicationInner {
            overlay,
            auth_delegation,
            moderation,
            plugin_data,
            text_message,
            user_stats,
            voice,
            shutdown,
        });
        Arc::new(Self { inner })
    }

    pub fn auth_delegation(&self) -> &Arc<AuthDelegationService> {
        &self.inner.auth_delegation
    }

    pub fn moderation(&self) -> &Arc<ModerationService> {
        &self.inner.moderation
    }

    pub fn plugin_data(&self) -> &Arc<PluginDataService> {
        &self.inner.plugin_data
    }

    pub fn text_message(&self) -> &Arc<TextMessageService> {
        &self.inner.text_message
    }

    pub fn user_stats(&self) -> &Arc<UserStatsService> {
        &self.inner.user_stats
    }

    pub fn voice(&self) -> &Arc<VoiceService> {
        &self.inner.voice
    }

    /// Cancel all background tasks and unregister the L3 handlers.
    pub async fn shutdown(&self) {
        self.inner.shutdown.cancel();
        self.inner
            .overlay
            .unregister_service(AUTH_DELEGATION_SERVICE_TAG);
        self.inner
            .overlay
            .unregister_service(MODERATION_SERVICE_TAG);
        self.inner
            .overlay
            .unregister_service(PLUGIN_DATA_SERVICE_TAG);
        self.inner
            .overlay
            .unregister_service(TEXT_MESSAGE_SERVICE_TAG);
        self.inner
            .overlay
            .unregister_service(USER_STATS_SERVICE_TAG);
        self.inner.overlay.unregister_service(VOICE_SERVICE_TAG);
        self.inner
            .overlay
            .unregister_service(VOICE_REPAIR_SERVICE_TAG);
        self.inner
            .overlay
            .unregister_service(VOICE_PATH_FEEDBACK_SERVICE_TAG);
    }
}
