use std::net::{IpAddr, SocketAddr};
use std::sync::Weak;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use shitspeak_auth::{
    AuthenticateAuxiliaryData, AuthenticateResult, AuthenticationExpiryAction,
    AuthenticationRejection, AuthenticationRejectionKind, Authenticator, Language, Privileges,
};
use shitspeak_core::ProtocolVersion;
use shitspeak_s2s::application::{
    AuthDelegationOutcome, AuthDelegationResponder, AuthDelegationResponse,
};

use crate::server::Server;

const AUTH_DELEGATION_WIRE_VERSION: u32 = 1;

#[derive(Clone)]
pub(crate) struct DecodedAuthRequest {
    username: String,
    password: Option<String>,
    auxiliary_data: AuthenticateAuxiliaryData,
}

impl DecodedAuthRequest {
    pub(crate) fn username(&self) -> &str {
        &self.username
    }

    pub(crate) fn password(&self) -> Option<&str> {
        self.password.as_deref()
    }

    pub(crate) fn auxiliary_data(&self) -> &AuthenticateAuxiliaryData {
        &self.auxiliary_data
    }
}

#[derive(Serialize, Deserialize)]
struct WireAuthRequest {
    version: u32,
    username: String,
    password: Option<String>,
    auxiliary_data: WireAuxiliaryData,
}

#[derive(Serialize, Deserialize)]
struct WireAuxiliaryData {
    certificate_hash: Option<Vec<u8>>,
    session_id: u32,
    client_instance_id: Option<u64>,
    ip_address: IpAddr,
    tls_ja3: Option<String>,
    tls_ja4: Option<String>,
    tls_ja4t: Option<String>,
    tls_ja4x: Option<String>,
    tls_ja4l: Option<String>,
    ip_ttl: Option<u8>,
    tls_sni: Option<String>,
    proxy_server_address: Option<SocketAddr>,
    packet_capture_backends: Vec<String>,
    packet_capture_backend: Option<String>,
    uses_proxy_protocol: bool,
    version: Option<ProtocolVersion>,
    client_name: Option<String>,
    os_name: Option<String>,
    os_version: Option<String>,
    auth_session_id: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct WireAuthResult {
    version: u32,
    user_id: Option<u32>,
    fqdn: Option<String>,
    display_name: Option<String>,
    groups: Vec<String>,
    is_superuser: bool,
    privileges: Vec<String>,
    virtual_server_id: Option<String>,
    language: Option<String>,
    max_bandwidth: Option<u32>,
    welcome_text: Option<String>,
    texture_url: Option<String>,
    comment_url: Option<String>,
    auth_session_id: Option<String>,
    authenticated_until: Option<String>,
    authentication_expiry_action: AuthenticationExpiryAction,
}

#[derive(Serialize, Deserialize)]
struct WireAuthRejection {
    version: u32,
    kind: WireRejectionKind,
    reason: Option<String>,
    message: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WireRejectionKind {
    WrongPassword,
    NoSuchUser,
    RetryLater,
    NetworkError,
}

fn encode_request(
    username: &str,
    password: Option<&str>,
    auxiliary_data: &AuthenticateAuxiliaryData,
) -> Result<Bytes, String> {
    let request = WireAuthRequest {
        version: AUTH_DELEGATION_WIRE_VERSION,
        username: username.to_owned(),
        password: password.map(ToOwned::to_owned),
        auxiliary_data: WireAuxiliaryData {
            certificate_hash: auxiliary_data
                .certificate_hash
                .as_ref()
                .map(|hash| hash.to_vec()),
            session_id: auxiliary_data.session_id,
            client_instance_id: auxiliary_data.client_instance_id,
            ip_address: auxiliary_data.ip_address,
            tls_ja3: auxiliary_data.tls_ja3.clone(),
            tls_ja4: auxiliary_data.tls_ja4.clone(),
            tls_ja4t: auxiliary_data.tls_ja4t.clone(),
            tls_ja4x: auxiliary_data.tls_ja4x.clone(),
            tls_ja4l: auxiliary_data.tls_ja4l.clone(),
            ip_ttl: auxiliary_data.ip_ttl,
            tls_sni: auxiliary_data.tls_sni.clone(),
            proxy_server_address: auxiliary_data.proxy_server_address,
            packet_capture_backends: auxiliary_data.packet_capture_backends.clone(),
            packet_capture_backend: auxiliary_data.packet_capture_backend.clone(),
            uses_proxy_protocol: auxiliary_data.uses_proxy_protocol,
            version: auxiliary_data.version,
            client_name: auxiliary_data.client_name.clone(),
            os_name: auxiliary_data.os_name.clone(),
            os_version: auxiliary_data.os_version.clone(),
            auth_session_id: auxiliary_data.auth_session_id.clone(),
        },
    };
    serde_json::to_vec(&request)
        .map(Bytes::from)
        .map_err(|error| error.to_string())
}

fn decode_request(payload: &[u8]) -> Result<DecodedAuthRequest, String> {
    let request: WireAuthRequest =
        serde_json::from_slice(payload).map_err(|error| error.to_string())?;
    if request.version != AUTH_DELEGATION_WIRE_VERSION {
        return Err(format!(
            "unsupported auth delegation payload version {}",
            request.version
        ));
    }
    let auxiliary = request.auxiliary_data;
    Ok(DecodedAuthRequest {
        username: request.username,
        password: request.password,
        auxiliary_data: AuthenticateAuxiliaryData {
            certificate_hash: auxiliary
                .certificate_hash
                .map(|hash| Bytes::copy_from_slice(&hash)),
            session_id: auxiliary.session_id,
            client_instance_id: auxiliary.client_instance_id,
            ip_address: auxiliary.ip_address,
            tls_ja3: auxiliary.tls_ja3,
            tls_ja4: auxiliary.tls_ja4,
            tls_ja4t: auxiliary.tls_ja4t,
            tls_ja4x: auxiliary.tls_ja4x,
            tls_ja4l: auxiliary.tls_ja4l,
            ip_ttl: auxiliary.ip_ttl,
            tls_sni: auxiliary.tls_sni,
            proxy_server_address: auxiliary.proxy_server_address,
            packet_capture_backends: auxiliary.packet_capture_backends,
            packet_capture_backend: auxiliary.packet_capture_backend,
            uses_proxy_protocol: auxiliary.uses_proxy_protocol,
            version: auxiliary.version,
            client_name: auxiliary.client_name,
            os_name: auxiliary.os_name,
            os_version: auxiliary.os_version,
            auth_session_id: auxiliary.auth_session_id,
        },
    })
}

fn encode_result(result: &AuthenticateResult) -> Result<Bytes, String> {
    let result = WireAuthResult {
        version: AUTH_DELEGATION_WIRE_VERSION,
        user_id: result.user_id,
        fqdn: result.fqdn.clone(),
        display_name: result.display_name.clone(),
        groups: result.groups.clone(),
        is_superuser: result.is_superuser,
        privileges: result
            .privileges
            .iter()
            .map(|privilege| privilege.name().to_owned())
            .collect(),
        virtual_server_id: result.virtual_server_id.clone(),
        language: result.language.as_ref().map(Language::tag),
        max_bandwidth: result.max_bandwidth,
        welcome_text: result.welcome_text.clone(),
        texture_url: result.texture_url.clone(),
        comment_url: result.comment_url.clone(),
        auth_session_id: result.auth_session_id.clone(),
        authenticated_until: result
            .authenticated_until
            .as_ref()
            .map(|time| time.to_rfc3339_opts(SecondsFormat::AutoSi, true)),
        authentication_expiry_action: result.authentication_expiry_action,
    };
    serde_json::to_vec(&result)
        .map(Bytes::from)
        .map_err(|error| error.to_string())
}

fn decode_result(payload: &[u8]) -> Result<AuthenticateResult, String> {
    let result: WireAuthResult =
        serde_json::from_slice(payload).map_err(|error| error.to_string())?;
    if result.version != AUTH_DELEGATION_WIRE_VERSION {
        return Err(format!(
            "unsupported auth delegation result version {}",
            result.version
        ));
    }
    let language = result
        .language
        .as_deref()
        .map(|tag| Language::parse(tag).ok_or_else(|| format!("invalid language tag {tag:?}")))
        .transpose()?;
    let authenticated_until = result
        .authenticated_until
        .as_deref()
        .map(DateTime::parse_from_rfc3339)
        .transpose()
        .map_err(|error| error.to_string())?
        .map(|time| time.with_timezone(&Utc));
    Ok(AuthenticateResult {
        user_id: result.user_id,
        fqdn: result.fqdn,
        display_name: result.display_name,
        groups: result.groups,
        is_superuser: result.is_superuser,
        privileges: Privileges::from_names(result.privileges.iter().map(String::as_str)),
        virtual_server_id: result.virtual_server_id,
        language,
        max_bandwidth: result.max_bandwidth,
        welcome_text: result.welcome_text,
        texture_url: result.texture_url,
        comment_url: result.comment_url,
        auth_session_id: result.auth_session_id,
        authenticated_until,
        authentication_expiry_action: result.authentication_expiry_action,
    })
}

fn encode_rejection(rejection: &AuthenticationRejection) -> Result<Bytes, String> {
    let kind = match rejection.kind() {
        AuthenticationRejectionKind::WrongPassword => WireRejectionKind::WrongPassword,
        AuthenticationRejectionKind::NoSuchUser => WireRejectionKind::NoSuchUser,
        AuthenticationRejectionKind::RetryLater => WireRejectionKind::RetryLater,
        AuthenticationRejectionKind::NetworkError => WireRejectionKind::NetworkError,
    };
    serde_json::to_vec(&WireAuthRejection {
        version: AUTH_DELEGATION_WIRE_VERSION,
        kind,
        reason: rejection.reason().map(ToOwned::to_owned),
        message: rejection.message().map(ToOwned::to_owned),
    })
    .map(Bytes::from)
    .map_err(|error| error.to_string())
}

fn decode_rejection(payload: &[u8]) -> Result<AuthenticationRejection, String> {
    let rejection: WireAuthRejection =
        serde_json::from_slice(payload).map_err(|error| error.to_string())?;
    if rejection.version != AUTH_DELEGATION_WIRE_VERSION {
        return Err(format!(
            "unsupported auth delegation rejection version {}",
            rejection.version
        ));
    }
    let kind = match rejection.kind {
        WireRejectionKind::WrongPassword => AuthenticationRejectionKind::WrongPassword,
        WireRejectionKind::NoSuchUser => AuthenticationRejectionKind::NoSuchUser,
        WireRejectionKind::RetryLater => AuthenticationRejectionKind::RetryLater,
        WireRejectionKind::NetworkError => AuthenticationRejectionKind::NetworkError,
    };
    let mut decoded = AuthenticationRejection::new(kind);
    if let Some(reason) = rejection.reason {
        decoded = decoded.with_reason(reason);
    }
    if let Some(message) = rejection.message {
        decoded = decoded.with_message(message);
    }
    Ok(decoded)
}

fn retry_later_payload(reason: Option<&str>) -> Bytes {
    let mut rejection = AuthenticationRejection::new(AuthenticationRejectionKind::RetryLater);
    if let Some(reason) = reason {
        rejection = rejection.with_reason(reason);
    }
    encode_rejection(&rejection).unwrap_or_default()
}

/// Authenticate locally, then on a network failure delegate the exact same
/// inputs to same-tagged peers one at a time.
pub(crate) async fn authenticate_client_with_delegation(
    server: &Server,
    authenticator: &dyn Authenticator,
    username: &str,
    password: Option<&str>,
    auxiliary_data: &AuthenticateAuxiliaryData,
) -> Result<AuthenticateResult, AuthenticationRejection> {
    let config = server.read_config();
    if !config.authenticator.delegate() {
        return authenticator
            .authenticate(username, password, auxiliary_data)
            .await;
    }
    let delegate_tag = config.authenticator.delegate_tag().unwrap_or_default();
    let request_timeout = config.s2s.application.auth_delegation().request_timeout();

    let local_result = match tokio::time::timeout(
        request_timeout,
        authenticator.authenticate(username, password, auxiliary_data),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(AuthenticationRejection::new(
            AuthenticationRejectionKind::NetworkError,
        )),
    };
    let fallback = match local_result {
        Err(rejection) if rejection.kind() == AuthenticationRejectionKind::NetworkError => {
            rejection
        }
        other => return other,
    };

    let request_payload = match encode_request(username, password, auxiliary_data) {
        Ok(payload) => payload,
        Err(error) => {
            tracing::warn!(%error, username, "failed to encode auth delegation request");
            return Err(fallback);
        }
    };
    let fallback_payload = match encode_rejection(&fallback) {
        Ok(payload) => payload,
        Err(error) => {
            tracing::warn!(%error, username, "failed to encode auth delegation fallback");
            return Err(fallback);
        }
    };

    tracing::warn!(
        username,
        delegate_tag,
        "local authentication failed with a network error; delegating to same-tag S2S peers"
    );
    match server
        .s2s_manager()
        .delegate_failed_authentication(
            request_payload,
            fallback_payload,
            delegate_tag.to_owned(),
        )
        .await
    {
        AuthDelegationOutcome::Authenticated(payload) => {
            decode_result(&payload).map_err(|error| {
                tracing::warn!(%error, username, "delegated authentication result was invalid");
                fallback.clone()
            })
        }
        AuthDelegationOutcome::Rejected(payload)
        | AuthDelegationOutcome::RetryLater(payload) => decode_rejection(&payload).map_or_else(
            |error| {
                tracing::warn!(%error, username, "delegated authentication rejection was invalid");
                Err(fallback)
            },
            Err,
        ),
    }
}

/// Receiver-side adapter that runs a delegated request through the local
/// server's admission queue and authenticator, never through another delegate.
pub struct ServerAuthDelegationResponder {
    server: Weak<Box<Server>>,
}

impl ServerAuthDelegationResponder {
    pub fn new(server: Weak<Box<Server>>) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self { server })
    }
}

#[async_trait]
impl AuthDelegationResponder for ServerAuthDelegationResponder {
    async fn authenticate(&self, payload: Bytes) -> AuthDelegationResponse {
        let Some(server) = self.server.upgrade() else {
            return AuthDelegationResponse::RetryLater(retry_later_payload(None));
        };
        let request = match decode_request(&payload) {
            Ok(request) => request,
            Err(error) => {
                tracing::warn!(%error, "delegated authentication request was invalid");
                return AuthDelegationResponse::RetryLater(retry_later_payload(Some(
                    "invalid delegated authentication request",
                )));
            }
        };
        match server.authenticate_delegated_client(request).await {
            Ok(result) => match encode_result(&result) {
                Ok(payload) => AuthDelegationResponse::Authenticated(payload),
                Err(error) => {
                    tracing::warn!(%error, "failed to encode delegated authentication result");
                    AuthDelegationResponse::RetryLater(retry_later_payload(Some(
                        "failed to encode delegated authentication result",
                    )))
                }
            },
            Err(rejection) => {
                let retry_later = matches!(
                    rejection.kind(),
                    AuthenticationRejectionKind::RetryLater
                        | AuthenticationRejectionKind::NetworkError
                );
                match encode_rejection(&rejection) {
                    Ok(payload) if retry_later => AuthDelegationResponse::RetryLater(payload),
                    Ok(payload) => AuthDelegationResponse::Rejected(payload),
                    Err(error) => {
                        tracing::warn!(%error, "failed to encode delegated authentication rejection");
                        AuthDelegationResponse::RetryLater(retry_later_payload(Some(
                            "failed to encode delegated authentication rejection",
                        )))
                    }
                }
            }
        }
    }
}

/// Encode/decode helpers used by runtime auth tests and local dispatch.
#[cfg(test)]
mod tests {
    use chrono::TimeZone as _;
    use shitspeak_auth::{AuthenticateResult, AuthenticationExpiryAction, Privilege};

    use super::*;

    fn complete_auxiliary_data() -> AuthenticateAuxiliaryData {
        AuthenticateAuxiliaryData {
            certificate_hash: Some(Bytes::from_static(&[0, 1, 2, 255])),
            session_id: 0x1234_5678,
            client_instance_id: Some(0xabcd_ef01_2345_6789),
            ip_address: "2001:db8::42".parse().unwrap(),
            tls_ja3: Some(String::new()),
            tls_ja4: Some("ja4".to_owned()),
            tls_ja4t: Some("ja4t".to_owned()),
            tls_ja4x: Some("ja4x".to_owned()),
            tls_ja4l: Some("ja4l".to_owned()),
            ip_ttl: Some(61),
            tls_sni: Some("voice.example.test".to_owned()),
            proxy_server_address: Some("[2001:db8::1]:443".parse().unwrap()),
            packet_capture_backends: vec!["af_packet".to_owned(), "pcap".to_owned()],
            packet_capture_backend: Some("af_packet".to_owned()),
            uses_proxy_protocol: true,
            version: Some(ProtocolVersion::new(1, 5, 0)),
            client_name: Some(String::new()),
            os_name: Some("Linux".to_owned()),
            os_version: None,
            auth_session_id: Some("opaque-session".to_owned()),
        }
    }

    fn complete_result() -> AuthenticateResult {
        let mut privileges = Privileges::empty();
        privileges.insert(Privilege::Invisible);
        privileges.insert(Privilege::Move);
        AuthenticateResult {
            user_id: Some(42),
            fqdn: Some("alice@example.test".to_owned()),
            display_name: Some(String::new()),
            groups: vec!["admin".to_owned(), String::new()],
            is_superuser: true,
            privileges,
            virtual_server_id: Some("tenant-a".to_owned()),
            language: Language::parse("zh-Hans").map(Some).unwrap(),
            max_bandwidth: Some(96_000),
            welcome_text: Some("welcome".to_owned()),
            texture_url: Some("https://example.test/a".to_owned()),
            comment_url: Some(String::new()),
            auth_session_id: Some("next-session".to_owned()),
            authenticated_until: Some(Utc.timestamp_opt(1_700_000_000, 123_456_789).unwrap()),
            authentication_expiry_action: AuthenticationExpiryAction::Reauth,
        }
    }

    #[test]
    fn request_payload_roundtrip_preserves_all_parameters_exactly() {
        let auxiliary = complete_auxiliary_data();
        let payload = encode_request("alice", Some(""), &auxiliary).unwrap();
        let decoded = decode_request(&payload).unwrap();
        assert_eq!(decoded.username(), "alice");
        assert_eq!(decoded.password(), Some(""));
        assert_eq!(decoded.auxiliary_data(), &auxiliary);

        let payload = encode_request("bob", None, &auxiliary).unwrap();
        let decoded = decode_request(&payload).unwrap();
        assert_eq!(decoded.username(), "bob");
        assert_eq!(decoded.password(), None);
        assert_eq!(decoded.auxiliary_data(), &auxiliary);
    }

    #[test]
    fn result_and_rejection_payloads_roundtrip_unchanged() {
        let result = complete_result();
        let payload = encode_result(&result).unwrap();
        assert_eq!(decode_result(&payload).unwrap(), result);

        for (kind, reason, message) in [
            (AuthenticationRejectionKind::WrongPassword, None, None),
            (
                AuthenticationRejectionKind::NoSuchUser,
                Some(""),
                Some("contact support"),
            ),
            (
                AuthenticationRejectionKind::RetryLater,
                Some("rate limited"),
                None,
            ),
            (
                AuthenticationRejectionKind::NetworkError,
                Some("idp unreachable"),
                None,
            ),
        ] {
            let mut rejection = AuthenticationRejection::new(kind);
            if let Some(reason) = reason {
                rejection = rejection.with_reason(reason);
            }
            if let Some(message) = message {
                rejection = rejection.with_message(message);
            }
            let payload = encode_rejection(&rejection).unwrap();
            assert_eq!(decode_rejection(&payload).unwrap(), rejection);
        }
    }
}
