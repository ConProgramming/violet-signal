use crate::{BAD_PROVISION, Environment, LinkError, LinkErrorKind, LinkedAccount, NET_FAILED, PreparedLink, Result, UNKNOWN_SUBMIT};
use base64::{Engine, engine::general_purpose::STANDARD};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use libsignal_core::{Aci, DeviceId};
use libsignal_net::{
    auth::Auth as HeaderAuth,
    chat::{AuthenticatedChatHeaders, ChatConnection, ChatHeaders, ConnectError, LanguageList, ReceiveStories, UnauthenticatedChatHeaders, Request,
        server_requests::ProvisioningEvent, ws},
    connect_state::{ConnectState, ConnectionResources, DefaultConnectorFactory, SUGGESTED_CONNECT_CONFIG},
    env::{self, Env, StaticIpOrder, UserAgent, constants::{CHAT_PROVISIONING_PATH, CHAT_WEBSOCKET_PATH}},
    infra::{AsHttpHeader, EnableDomainFronting, OverrideNagleAlgorithm, dns::DnsResolver,
        route::{DirectOrProxyMode, DirectOrProxyProvider, PreconnectingFactory}, utils::no_network_change_events},
};
use libsignal_net_chat::api::Auth;
use libsignal_provisioning::v1::RecvProvisionCiphertextState;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use std::{collections::HashMap, time::Duration};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

const CONNECTION_TIMEOUT: Duration = Duration::from_secs(35);
const QR_TIMEOUT: Duration = Duration::from_secs(30);
const SCAN_TIMEOUT: Duration = Duration::from_secs(180);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ENVELOPE: usize = 96 * 1024;

impl Environment {
    pub(crate) fn upstream(self) -> Env<'static> { match self { Self::Production => env::PROD, Self::Staging => env::STAGING } }
}

fn connection_error(error: ConnectError) -> LinkError {
    match error {
        ConnectError::Timeout => LinkError::new(LinkErrorKind::Timeout, "Signal connection timed out."),
        ConnectError::AllAttemptsFailed => LinkError::new(LinkErrorKind::Network, "All secure Signal network routes failed."),
        ConnectError::InvalidConnectionConfiguration => LinkError::new(LinkErrorKind::Network, "Signal's connection configuration was rejected."),
        ConnectError::RetryLater(_) => LinkError::new(LinkErrorKind::Network, "Signal asked this device to retry later."),
        ConnectError::AppExpired => LinkError::new(LinkErrorKind::Rejected, "Signal requires a newer client version."),
        ConnectError::DeviceDeregistered => LinkError::new(LinkErrorKind::Rejected, "Signal rejected this device's authentication."),
        ConnectError::WebSocket(_) => NET_FAILED,
    }
}

pub(crate) async fn connect(environment: Environment, path: &'static str, headers: Option<ChatHeaders>, listener: ws::EventListener) -> Result<ChatConnection> {
    let environment = environment.upstream();
    let network_change = no_network_change_events();
    let resolver = DnsResolver::new_with_static_fallback(environment.static_fallback(StaticIpOrder::HARDCODED), &network_change);
    let state = ConnectState::new_with_transport_connector(SUGGESTED_CONNECT_CONFIG,
        PreconnectingFactory::new(DefaultConnectorFactory, Duration::ZERO));
    let config = &environment.chat_domain_config.connect;
    let resources = ConnectionResources {connect_state: &state, dns_resolver: &resolver,
        network_change_event: &network_change, confirmation_header_name: config.confirmation_header_name.map(HeaderName::from_static)};
    let routes = DirectOrProxyProvider {inner: config.route_provider(EnableDomainFronting::No, OverrideNagleAlgorithm::UseSystemDefault),
        mode: DirectOrProxyMode::DirectOnly};
    let user_agent = UserAgent::with_libsignal_version("VioletSignal/0.1");
    let pending = tokio::time::timeout(CONNECTION_TIMEOUT, ChatConnection::start_connect_with(
        resources, config.service, routes, path, &user_agent, environment.chat_ws_config, headers, "violet-signal"
    )).await.map_err(|_| LinkError::new(LinkErrorKind::Timeout, "Signal connection timed out."))?.map_err(connection_error)?;
    Ok(ChatConnection::finish_connect(tokio::runtime::Handle::current(), pending, HashMap::new(), false, listener))
}

fn make_qr(address: &str, public_key: &[u8; 33], history: bool) -> Result<Zeroizing<String>> {
    if address.is_empty() || address.len() > 512 || address.chars().any(char::is_control) { return Err(BAD_PROVISION); }
    let public_key = STANDARD.encode(public_key);
    let capabilities=if history{"nopni%2Cnopni2%2Cbackup5"}else{"nopni%2Cnopni2"};
    Ok(Zeroizing::new(format!("sgnl://linkdevice?uuid={}&pub_key={}&capabilities={capabilities}",
        utf8_percent_encode(address, NON_ALPHANUMERIC), utf8_percent_encode(&public_key, NON_ALPHANUMERIC))))
}

pub(crate) fn synthetic_qr_check() -> Result<()> {
    let mut key = [0xff; 33];
    key[0] = 5;
    let qr = make_qr("opaque/+id=", &key, false)?;
    assert!(qr.starts_with("sgnl://linkdevice?uuid=opaque%2F%2Bid%3D&pub_key="));
    assert!(qr.ends_with("&capabilities=nopni%2Cnopni2"));
    assert!(!qr.contains('+'));
    let encoded_key = qr.split_once("&pub_key=").unwrap().1.split_once('&').unwrap().0;
    let decoded_key = percent_encoding::percent_decode_str(encoded_key).decode_utf8().map_err(|_| BAD_PROVISION)?;
    assert_eq!(STANDARD.decode(decoded_key.as_bytes()).map_err(|_| BAD_PROVISION)?, key);
    assert!(make_qr("", &key, false).is_err());
    assert!(make_qr("opaque/+id=",&key,true)?.ends_with("capabilities=nopni%2Cnopni2%2Cbackup5"));
    println!("PASS official phone-compatible legacy Signal linking QR wire format (synthetic address and key)");
    Ok(())
}

type Event = std::result::Result<ProvisioningEvent, ()>;

fn event_channel() -> (ws::EventListener, mpsc::Receiver<Event>) {
    let (tx, events) = mpsc::channel(8);
    let listener: ws::EventListener = Box::new(move |event| {
        if matches!(&event, ws::ListenerEvent::ReceivedAlerts(_)) { return; }
        let converted = ProvisioningEvent::try_from(event).map_err(|_| ());
        let _ = tx.try_send(converted);
    });
    (listener, events)
}

/// Only the genuine unauthenticated provisioning session owns this QR and
/// ephemeral private key. Dropping it closes the upstream connection's sender.
pub struct LinkSession {
    environment: Environment,
    connection: ChatConnection,
    events: mpsc::Receiver<Event>,
    cipher: RecvProvisionCiphertextState,
    qr: Zeroizing<String>,
}

impl LinkSession {
    pub async fn start(environment: Environment) -> Result<Self> {
        Self::start_inner(environment,false).await
    }

    /// Explicit owner opt-in to the primary phone's historical-transfer
    /// choice. The ordinary linking path continues to omit backup5.
    pub async fn start_with_history(environment: Environment) -> Result<Self> {
        Self::start_inner(environment,true).await
    }

    async fn start_inner(environment:Environment,history:bool)->Result<Self>{
        let cipher = RecvProvisionCiphertextState::generate(&mut rand::rng());
        let (listener, events) = event_channel();
        let connection = connect(environment, CHAT_PROVISIONING_PATH, None, listener).await?;
        Self::wait_for_address(environment, connection, events, cipher,history).await
    }

    async fn wait_for_address(environment: Environment, connection: ChatConnection,
        mut events: mpsc::Receiver<Event>, cipher: RecvProvisionCiphertextState, history:bool) -> Result<Self> {
        let qr = tokio::time::timeout(QR_TIMEOUT, async {
            loop {
                match events.recv().await {
                    Some(Ok(ProvisioningEvent::ReceivedAddress {address, send_ack})) => {
                        let qr = make_qr(&address, &cipher.public_key(),history);
                        send_ack(if qr.is_ok() {StatusCode::OK} else {StatusCode::BAD_REQUEST}).map_err(|_| NET_FAILED)?;
                        return qr;
                    }
                    Some(Ok(ProvisioningEvent::ServerTimestamp(_))) => {}
                    Some(Ok(ProvisioningEvent::Stopped(_))) | None => return Err(NET_FAILED),
                    _ => return Err(BAD_PROVISION),
                }
            }
        }).await.map_err(|_| LinkError::new(LinkErrorKind::Timeout, "Signal did not provide a linking address in time."))??;
        Ok(Self { environment, connection, events, cipher, qr })
    }

    /// Display only in the local QR view. This is session material and must
    /// never be logged, copied into crash reports, or shared with agents.
    pub fn qr_url(&self) -> &str { &self.qr }

    pub async fn receive(mut self) -> Result<PreparedLink> {
        let prepared = tokio::time::timeout(SCAN_TIMEOUT, async {
            loop {
                match self.events.recv().await {
                    Some(Ok(ProvisioningEvent::ReceivedEnvelope { envelope, send_ack })) => {
                        let result = if envelope.len() > MAX_ENVELOPE { Err(BAD_PROVISION) } else {
                            self.cipher.decrypt_envelope(&envelope).map(Zeroizing::new).map_err(|_| BAD_PROVISION)
                                .and_then(|plain| PreparedLink::from_plain(self.environment, &plain))
                        };
                        send_ack(if result.is_ok() {StatusCode::OK} else {StatusCode::BAD_REQUEST}).map_err(|_| NET_FAILED)?;
                        return result;
                    }
                    Some(Ok(ProvisioningEvent::ServerTimestamp(_))) => {}
                    Some(Ok(ProvisioningEvent::Stopped(_))) | None => return Err(NET_FAILED),
                    _ => return Err(BAD_PROVISION),
                }
            }
        }).await.map_err(|_| LinkError::new(LinkErrorKind::Timeout, "The linking QR expired. Open a new link session."))?;
        let _ = tokio::time::timeout(Duration::from_secs(3), self.connection.disconnect()).await;
        prepared
    }

    pub async fn cancel(self) {
        let _ = tokio::time::timeout(Duration::from_secs(3), self.connection.disconnect()).await;
    }
}

pub(crate) async fn register(environment: Environment, aci: &str, password: &str, body: &[u8]) -> Result<(u16, Zeroizing<Vec<u8>>)> {
    let connection = connect(environment, CHAT_WEBSOCKET_PATH,
        Some(UnauthenticatedChatHeaders {languages: LanguageList::default()}.into()), Box::new(|_| {})).await?;
    send_registration(connection, aci, password, body).await
}

pub(crate) async fn send_registration(connection: ChatConnection, aci: &str, password: &str, body: &[u8]) -> Result<(u16, Zeroizing<Vec<u8>>)> {
    let mut headers = HeaderMap::new();
    let (name, value) = HeaderAuth {username: aci, password}.as_header();
    headers.insert(name, value);
    headers.insert(http::header::CONTENT_TYPE, HeaderValue::from_static("application/json; charset=utf-8"));
    // Use the same unauthenticated chat WebSocket request path as Signal Desktop.
    // Any error once send has been invoked is an ambiguous mutation result.
    let request = Request {method: Method::PUT, path: "/v1/devices/link".parse().expect("static link path"),
        headers, body: Some(bytes::Bytes::copy_from_slice(body))};
    let reply = connection.send(request, REQUEST_TIMEOUT).await.map_err(|_| UNKNOWN_SUBMIT)?;
    let _ = tokio::time::timeout(Duration::from_secs(3), connection.disconnect()).await;
    Ok((reply.status.as_u16(), Zeroizing::new(reply.body.unwrap_or_default().to_vec())))
}

pub(crate) async fn synthetic_transport_test() -> Result<()> {
    use libsignal_net::chat::{RequestProto, fake::{FakeChatOptions, ReceiveRequestError}};
    use libsignal_protocol::IdentityKeyPair;
    use prost::Message;
    use crate::wire::ProvisionMessage;

    #[derive(Message)]
    struct Address { #[prost(string, optional, tag="1")] address: Option<String> }
    let (listener, events) = event_channel();
    let (connection, remote) = ChatConnection::new_fake(tokio::runtime::Handle::current(), listener, FakeChatOptions::default());
    let cipher = RecvProvisionCiphertextState::generate(&mut rand::rng());
    remote.send_request(RequestProto {verb: Some("PUT".into()), path: Some("/v1/address".into()),
        body: Some(Address {address: Some("fixture-server/id+1".into())}.encode_to_vec().into()), headers: vec![], id: Some(19)}).map_err(|_| NET_FAILED)?;
    let session = LinkSession::wait_for_address(Environment::Production, connection, events, cipher,false).await?;
    assert!(session.qr_url().starts_with("sgnl://linkdevice?uuid=fixture%2Dserver%2Fid%2B1"));
    assert!(matches!(remote.receive_request().await, Err(ReceiveRequestError::GotResponse)));
    let encoded_key = session.qr_url().split_once("&pub_key=").unwrap().1.split_once('&').unwrap().0;
    let key: [u8;33] = STANDARD.decode(percent_encoding::percent_decode_str(encoded_key).decode_utf8().map_err(|_| BAD_PROVISION)?.as_bytes())
        .map_err(|_| BAD_PROVISION)?.try_into().map_err(|_| BAD_PROVISION)?;
    let mut rng = rand::rng();
    let identity = IdentityKeyPair::generate(&mut rng);
    let aci = uuid::Uuid::from_bytes([0x12;16]);
    let mut message = ProvisionMessage::default();
    message.aci_binary = Some(aci.as_bytes().to_vec());
    message.aci_public = Some(identity.public_key().serialize().to_vec());
    message.aci_private = Some(identity.private_key().serialize().to_vec());
    message.profile_key = Some(vec![0x34;32]);
    message.provisioning_code = Some("fixture-only-code".into());
    message.provisioning_version = Some(1);
    message.account_entropy_pool = Some("b".repeat(64));
    message.auth_credential_salt = Some(vec![0x56;16]);
    let plain = Zeroizing::new(message.encode_to_vec());
    let sealed = libsignal_provisioning::v1::encrypt_provision_message(&mut rng, &key, &plain).map_err(|_| BAD_PROVISION)?;
    remote.send_request(RequestProto {verb: Some("PUT".into()), path: Some("/v1/message".into()),
        body: Some(sealed.into()), headers: vec![], id: Some(20)}).map_err(|_| NET_FAILED)?;
    let (prepared, acknowledgement) = tokio::join!(session.receive(), async {
        let ack = remote.receive_request().await;
        let _ = remote.send_close(None);
        ack
    });
    assert!(matches!(acknowledgement, Err(ReceiveRequestError::GotResponse)));
    let pending = prepared?.prepare_registration("Violet fixture")?;
    pending.synthetic_confirm_wire().await?;
    println!("PASS actual upstream WebSocket state machine parsed address/envelope, ACKed both and submitted one synthetic link request");
    Ok(())
}

pub(crate) async fn verify(account: &LinkedAccount) -> Result<()> {
    let aci = Aci::parse_from_service_id_string(account.aci()).ok_or(crate::BAD_RECORD)?;
    let device_id = DeviceId::try_from(account.device_id()).map_err(|_| crate::BAD_RECORD)?;
    let headers = AuthenticatedChatHeaders {aci, device_id, password: account.password().into(),
        receive_stories: ReceiveStories::from(false), languages: LanguageList::default()};
    let connection = connect(account.environment(), CHAT_WEBSOCKET_PATH, Some(headers.into()), Box::new(|_| {})).await?;
    let client = Auth(connection.shared_h2_connection().ok_or(NET_FAILED)?);
    let devices = tokio::time::timeout(REQUEST_TIMEOUT, client.get_devices()).await
        .map_err(|_| LinkError::new(LinkErrorKind::Timeout, "Signal device confirmation timed out."))?.map_err(|_| NET_FAILED)?;
    let matches = devices.iter().any(|device| u32::from(device.id) == account.device_id() && u32::from(device.registration_id) == account.aci_registration_id());
    let _ = tokio::time::timeout(Duration::from_secs(3), connection.disconnect()).await;
    if matches { Ok(()) } else { Err(LinkError::new(LinkErrorKind::Rejected, "Signal could not confirm this device's registration.")) }
}

/// A dedicated authenticated archive-poll connection. Any live chat message
/// received while restoring history is deliberately left unacknowledged.
pub async fn connect_history_transport(account: &LinkedAccount) -> Result<ChatConnection> {
    if account.ephemeral_backup_key().is_none() { return Err(crate::BAD_RECORD); }
    let aci = Aci::parse_from_service_id_string(account.aci()).ok_or(crate::BAD_RECORD)?;
    let device_id = DeviceId::try_from(account.device_id()).map_err(|_| crate::BAD_RECORD)?;
    let headers = AuthenticatedChatHeaders {aci, device_id, password: account.password().into(),
        receive_stories: ReceiveStories::from(false), languages: LanguageList::default()};
    connect(account.environment(), CHAT_WEBSOCKET_PATH, Some(headers.into()), Box::new(|_| {})).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn qr_uses_phone_scanner_format() {
        let key = [0xff; 33];
        let qr = make_qr("opaque/+id=", &key,false).unwrap();
        assert!(qr.starts_with("sgnl://linkdevice?uuid=opaque%2F%2Bid%3D&pub_key="));
        assert!(qr.ends_with("&capabilities=nopni%2Cnopni2"));
        assert!(!qr.contains('+'));
        assert!(make_qr("", &key,false).is_err());
        assert!(make_qr("opaque",&key,true).unwrap().ends_with("capabilities=nopni%2Cnopni2%2Cbackup5"));
    }
}
