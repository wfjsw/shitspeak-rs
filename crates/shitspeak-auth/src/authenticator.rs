use std::net::IpAddr;
use std::net::SocketAddr;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use shitspeak_core::ProtocolVersion;

use crate::{Language, Privileges};

pub fn canonical_authenticator_ip(ip_address: IpAddr) -> IpAddr {
    match ip_address {
        IpAddr::V4(_) => ip_address,
        IpAddr::V6(ipv6) => ipv6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ipv6)),
    }
}

/// Normalize an IPv4-mapped IPv6 endpoint so a dual-stack listener reports
/// the same endpoint representation as an IPv4 packet observer.
pub fn canonical_socket_addr(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonical_authenticator_ip(address.ip()), address.port())
}

/// Treat an empty authenticator selection as no override so the client stays
/// in the server that accepted the connection.
pub fn normalize_virtual_server_id(server_id: Option<String>) -> Option<String> {
    server_id.and_then(|server_id| (!server_id.trim().is_empty()).then_some(server_id))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthenticationRejectionKind {
    WrongPassword,
    NoSuchUser,
    /// Transient non-network failure. It does not trigger S2S delegation.
    RetryLater,
    /// The authentication backend could not complete because of a network
    /// failure (or an unreachable backend timeout). Only this kind triggers
    /// S2S authentication delegation.
    NetworkError,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationRejection {
    kind: AuthenticationRejectionKind,
    reason: Option<String>,
    message: Option<String>,
}

impl AuthenticationRejection {
    pub fn new(kind: AuthenticationRejectionKind) -> Self {
        Self {
            kind,
            reason: None,
            message: None,
        }
    }

    /// Sets the reason included in the client's rejection response.
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// Sets a private server text message sent before the rejection response.
    pub fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(message.into());
        self
    }

    pub fn kind(&self) -> AuthenticationRejectionKind {
        self.kind
    }
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct AuthenticateResult {
    pub user_id: Option<u32>,
    /// Authenticator-assigned, globally unique user identifier.
    pub fqdn: Option<String>,
    pub display_name: Option<String>,
    pub groups: Vec<String>,
    pub is_superuser: bool,
    /// Capabilities granted outside of the channel ACL model.
    pub privileges: Privileges,
    /// Optional server-id scope selected by the authenticator.  Configured
    /// virtual-server entrypoints do not constrain this value.
    pub virtual_server_id: Option<String>,
    /// Preferred language for server-generated messages sent to this client.
    /// `None` leaves the choice to the server's `default_language` config.
    pub language: Option<Language>,
    /// Optional per-client maximum bandwidth advertised to the authenticated
    /// client. `None` uses the server-wide `max_bandwidth` config value.
    pub max_bandwidth: Option<u32>,
    /// Optional welcome text sent to this client in place of the configured
    /// `welcome_text`. `None` (and an empty string) keeps the configured text.
    pub welcome_text: Option<String>,
    /// Optional URL for the user's texture/avatar blob.
    /// When present the server fetches this URL, SHA-1s the content,
    /// and stores it in `SessionBlobStore`.
    pub texture_url: Option<String>,
    /// Optional URL for the user's comment blob.
    pub comment_url: Option<String>,
    /// Opaque authentication-session identifier returned by the authenticator.
    pub auth_session_id: Option<String>,
    /// Absolute time at which this authentication result expires.
    pub authenticated_until: Option<DateTime<Utc>>,
    /// Action to take when `authenticated_until` has passed.
    pub authentication_expiry_action: AuthenticationExpiryAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticationExpiryAction {
    Reauth,
    #[default]
    Kick,
    Deregister,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticateAuxiliaryData {
    pub certificate_hash: Option<Bytes>,
    pub session_id: u32,
    /// Stable identifier for the client connection instance, when available.
    pub client_instance_id: Option<u64>,
    pub ip_address: IpAddr,
    pub tls_ja3: Option<String>,
    pub tls_ja4: Option<String>,
    /// TCP SYN fingerprint. This is unavailable when the listener cannot
    /// observe the client's SYN packet (for example behind a TCP proxy).
    pub tls_ja4t: Option<String>,
    /// X.509 construction fingerprint of the presented client certificate.
    pub tls_ja4x: Option<String>,
    /// TCP distance/location fingerprint. This requires TCP packet metadata.
    pub tls_ja4l: Option<String>,
    /// Initial client IP TTL or IPv6 hop limit observed in the TCP SYN.
    /// This is unavailable when the listener cannot observe the SYN packet.
    pub ip_ttl: Option<u8>,
    /// The SNI name presented by the TLS client, when present.
    pub tls_sni: Option<String>,
    /// Transport address of the trusted PROXY-protocol peer. Present only
    /// when the connection supplied and passed PROXY-protocol validation.
    pub proxy_server_address: Option<SocketAddr>,
    /// Ranked packet capture backends available to this server process.
    pub packet_capture_backends: Vec<String>,
    /// Packet capture backend selected at server startup, if it was activated.
    pub packet_capture_backend: Option<String>,
    pub uses_proxy_protocol: bool,
    pub version: Option<ProtocolVersion>,
    pub client_name: Option<String>,
    pub os_name: Option<String>,
    pub os_version: Option<String>,
    /// Opaque authentication-session identifier from the previous successful
    /// authentication, when this call is a reauthentication.
    pub auth_session_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ExternalAuthClaims {
    pub subject: u32,
    pub username: String,
    pub display_name: Option<String>,
    pub groups: Vec<String>,
}

/// A registered user entry returned by [`Authenticator::get_registered_users`].
#[derive(Debug, Clone)]
pub struct RegisteredUser {
    pub user_id: u32,
    pub name: String,
}

#[async_trait]
pub trait Authenticator: Send + Sync + 'static {
    async fn authenticate(
        &self,
        username: &str,
        password: Option<&str>,
        auxiliary_data: &AuthenticateAuxiliaryData,
    ) -> Result<AuthenticateResult, AuthenticationRejection>;

    async fn authenticate_external(
        &self,
        claims: &ExternalAuthClaims,
        auxiliary_data: &AuthenticateAuxiliaryData,
    ) -> Result<AuthenticateResult, AuthenticationRejection> {
        let _ = auxiliary_data;
        Ok(AuthenticateResult {
            user_id: Some(claims.subject),
            fqdn: None,
            display_name: claims
                .display_name
                .clone()
                .or_else(|| Some(claims.username.clone())),
            groups: claims.groups.clone(),
            is_superuser: false,
            privileges: Privileges::empty(),
            virtual_server_id: None,
            language: None,
            max_bandwidth: None,
            welcome_text: None,
            texture_url: None,
            comment_url: None,
            auth_session_id: None,
            authenticated_until: None,
            authentication_expiry_action: AuthenticationExpiryAction::default(),
        })
    }

    // ── Optional blob helpers (default: no-op) ────────────────────────────

    /// Retrieve the raw texture bytes for a registered user.
    /// Default: always returns `None`.
    async fn get_user_texture(&self, _user_id: u32) -> Option<Bytes> {
        None
    }

    /// Retrieve the comment string for a registered user.
    /// Default: always returns `None`.
    async fn get_user_comment(&self, _user_id: u32) -> Option<String> {
        None
    }

    /// Persist a new texture for a registered user.
    /// Default: silently succeeds (no-op).
    async fn set_user_texture(&self, _user_id: u32, _data: Bytes) -> Result<(), ()> {
        Ok(())
    }

    /// Persist a new comment for a registered user.
    /// Default: silently succeeds (no-op).
    async fn set_user_comment(&self, _user_id: u32, _comment: String) -> Result<(), ()> {
        Ok(())
    }

    // ── Optional user-list helpers (default: empty / no-op) ──────────────

    /// Look up registered users by name prefix/substring.
    /// Default: returns an empty list.
    async fn get_registered_users(&self, _name_filter: &str) -> Vec<RegisteredUser> {
        Vec::new()
    }

    /// Unregister (delete) a user by ID.
    /// Default: silently succeeds (no-op).
    async fn unregister_user(&self, _user_id: u32) -> Result<(), ()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::{canonical_authenticator_ip, canonical_socket_addr, normalize_virtual_server_id};

    #[test]
    fn canonical_authenticator_ip_unmaps_ipv4_mapped_ipv6() {
        let mapped = IpAddr::V6(Ipv6Addr::from([0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001]));

        assert_eq!(
            canonical_authenticator_ip(mapped),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
        );
    }

    #[test]
    fn canonical_authenticator_ip_keeps_native_ipv6() {
        let native = IpAddr::V6(Ipv6Addr::LOCALHOST);

        assert_eq!(canonical_authenticator_ip(native), native);
    }

    #[test]
    fn canonical_socket_addr_unmaps_ipv4_mapped_ipv6() {
        let mapped: SocketAddr = "[::ffff:118.171.43.53]:60842".parse().unwrap();

        assert_eq!(
            canonical_socket_addr(mapped),
            "118.171.43.53:60842".parse().unwrap()
        );
    }

    #[test]
    fn blank_virtual_server_selection_keeps_the_incoming_server() {
        assert_eq!(normalize_virtual_server_id(None), None);
        assert_eq!(normalize_virtual_server_id(Some(String::new())), None);
        assert_eq!(normalize_virtual_server_id(Some(" \t\n ".to_owned())), None);
        assert_eq!(
            normalize_virtual_server_id(Some("tenant-a".to_owned())),
            Some("tenant-a".to_owned())
        );
    }
}
