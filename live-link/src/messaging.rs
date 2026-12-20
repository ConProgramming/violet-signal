//! Live authenticated Signal transport for the caller's durable protocol store.
//! The transport owns only encrypted envelopes and public pre-key operations.
mod outbound_media;
pub use outbound_media::UploadedAttachment;
use crate::{Environment, LinkError, LinkErrorKind, LinkedAccount, network};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, Method, StatusCode};
use libsignal_core::{Aci, DeviceId, E164, ServiceId, ServiceIdKind};
use libsignal_net::{
    auth::Auth as HeaderAuth,
    cdsi::{CdsiConnection, LookupRequest},
    chat::{
        AuthenticatedChatHeaders, ChatConnection, GrpcBody, LanguageList, ReceiveStories,
        UnauthenticatedChatHeaders,
        server_requests::{ResponseEnvelopeSender, ServerEvent},
        ws,
    },
    connect_state::{ConnectState, ConnectionResources, SUGGESTED_CONNECT_CONFIG},
    enclave::AnyEnclaveEndpoint as _,
    env::{StaticIpOrder, constants::CHAT_WEBSOCKET_PATH},
    infra::{
        Alpn, EnableDomainFronting, OverrideNagleAlgorithm,
        certs::RootCertificates,
        dns::DnsResolver,
        host::Host,
        http_client::{AggregatingHttp2Client, Http2Client, Http2Connector},
        route::{
            Connector, DirectOrProxyProvider, HttpRouteFragment, HttpVersion, TcpRoute,
            TlsRouteFragment,
        },
        tcp_ssl::{StatelessTcp, StatelessTls},
        utils::no_network_change_events,
    },
};
use libsignal_net_chat::{
    api::{
        Auth, RequestError, Unauth,
        messages::{
            AuthenticatedChatApi as _, MismatchedDeviceError, SingleOutboundMessage,
            UnsealedSendFailure,
        },
        usernames::UnauthenticatedChatApi as _,
    },
    grpc::keys::{DeviceSpecifier, PublicEcPreKey, PublicKemPreKey, PublicSignedEcPreKey},
};
use libsignal_net_grpc::proto::chat::credentials::{
    ExternalServiceType, GetExternalServiceCredentialsRequest,
    credentials_client::CredentialsClient,
};
use libsignal_protocol::{
    CiphertextMessage, CiphertextMessageType, GenericSignedPreKey, IdentityKeyPair,
    KyberPreKeyRecord, PreKeyRecord, PublicKey, SignedPreKeyRecord, Timestamp,
};
use std::{
    borrow::Cow,
    collections::HashSet,
    convert::Infallible,
    future::Future,
    num::NonZeroU16,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex, Notify, mpsc};
use zeroize::Zeroize;

pub use libsignal_net_chat::grpc::{
    devices::LinkedDevice,
    keys::{PreKeyCounts, PreKeysResponse},
};
pub(crate) mod fixture;
mod groups;
pub use groups::{
    GroupCreateMember, GroupMember, GroupSnapshot, MAX_CREATE_MEMBERS, MAX_CREATE_TITLE_BYTES,
    PreparedGroupCreation,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(35);
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_QUEUED_ENVELOPES: usize = 64;
const MAX_QUEUE_BYTES: usize = 8 * 1024 * 1024;
const MAX_ENVELOPE: usize = 1024 * 1024;
const MAX_MESSAGE: usize = 256 * 1024;
const MAX_CONTACT_BLOB: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub enum MessagingError {
    InvalidInput,
    InvalidPreKeys,
    NotFound,
    Network,
    Disconnected,
    Timeout,
    Rejected,
    ChallengeRequired,
    RateLimited {
        retry_after_seconds: u32,
    },
    MismatchedDevices {
        missing: Vec<DeviceId>,
        extra: Vec<DeviceId>,
        stale: Vec<DeviceId>,
    },
    Uncertain,
    QueueOverflow,
    Unsupported,
}
impl MessagingError {
    pub fn user_message(&self) -> &'static str {
        match self {
            Self::InvalidInput => "Invalid Signal recipient or message.",
            Self::InvalidPreKeys => "Local Signal prekeys are invalid.",
            Self::NotFound => "Signal could not find that recipient or device.",
            Self::Network => "Unable to establish a secure Signal connection.",
            Self::Disconnected => "Signal disconnected. Reconnect to resume.",
            Self::Timeout => "The Signal request timed out.",
            Self::Rejected => "Signal rejected this device's authentication.",
            Self::ChallengeRequired => "Signal requires a rate-limit challenge before sending.",
            Self::RateLimited { .. } => "Signal requested a waiting period before retrying.",
            Self::MismatchedDevices { .. } => {
                "The recipient's device list changed. Refresh the device sessions."
            }
            Self::Uncertain => {
                "Signal may have accepted the request. Preserve pending state before retrying."
            }
            Self::QueueOverflow => {
                "Too many unprocessed Signal envelopes. Reconnect to resume delivery."
            }
            Self::Unsupported => "Signal's secure HTTP/2 route is unavailable.",
        }
    }
}
impl std::fmt::Display for MessagingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.user_message())
    }
}
impl std::error::Error for MessagingError {}
type Result<T> = std::result::Result<T, MessagingError>;

fn link_error(error: LinkError) -> MessagingError {
    match error.kind() {
        LinkErrorKind::Timeout => MessagingError::Timeout,
        LinkErrorKind::Rejected => MessagingError::Rejected,
        _ => MessagingError::Network,
    }
}

fn rpc_error<E>(
    error: RequestError<E>,
    mutating: bool,
    other: impl FnOnce(E) -> MessagingError,
) -> MessagingError {
    match error {
        RequestError::Other(error) => other(error),
        RequestError::Challenge(_) => MessagingError::ChallengeRequired,
        RequestError::RetryLater(retry) => MessagingError::RateLimited {
            retry_after_seconds: retry.retry_after_seconds,
        },
        _ if mutating => MessagingError::Uncertain,
        RequestError::Timeout => MessagingError::Timeout,
        RequestError::Disconnected(_) => MessagingError::Disconnected,
        _ => MessagingError::Network,
    }
}

async fn rpc<T, E>(
    future: impl Future<Output = std::result::Result<T, RequestError<E>>>,
    mutating: bool,
    other: impl FnOnce(E) -> MessagingError,
) -> Result<T> {
    tokio::time::timeout(REQUEST_TIMEOUT, future)
        .await
        .map_err(|_| {
            if mutating {
                MessagingError::Uncertain
            } else {
                MessagingError::Timeout
            }
        })?
        .map_err(|error| rpc_error(error, mutating, other))
}

fn impossible(value: Infallible) -> MessagingError {
    match value {}
}

/// Outbound encrypted content. There is one independently encrypted message
/// per destination device. The transport has no access to plaintext content.
pub struct DeviceMessage {
    pub device_id: DeviceId,
    pub registration_id: u32,
    pub ciphertext: CiphertextMessage,
}

/// The message stays unacknowledged until the protocol store commits it.
pub struct IncomingEnvelope {
    bytes: Bytes,
    timestamp: Timestamp,
    ack: Option<ResponseEnvelopeSender>,
    queued_bytes: Arc<std::sync::atomic::AtomicUsize>,
}
impl IncomingEnvelope {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn server_delivery_timestamp(&self) -> Timestamp {
        self.timestamp
    }
    pub fn ack(mut self) -> Result<()> {
        self.ack.take().ok_or(MessagingError::Disconnected)?(StatusCode::OK)
            .map_err(|_| MessagingError::Disconnected)
    }
    /// Leave the envelope unacknowledged for a later delivery after reconnect.
    pub fn reject(self) {
        drop(self);
    }
}
impl Drop for IncomingEnvelope {
    fn drop(&mut self) {
        self.queued_bytes
            .fetch_sub(self.bytes.len(), Ordering::AcqRel);
    }
}

pub enum MessagingEvent {
    Envelope(IncomingEnvelope),
    QueueEmpty,
    ServerTimestamp(Timestamp),
    Disconnected,
}

struct EventQueue {
    receiver: Mutex<mpsc::Receiver<MessagingEvent>>,
    overflow: Arc<AtomicBool>,
    overflow_signal: Arc<Notify>,
    disconnected: Arc<AtomicBool>,
}

fn event_queue() -> (ws::EventListener, EventQueue) {
    let (sender, receiver) = mpsc::channel(MAX_QUEUED_ENVELOPES);
    let overflow = Arc::new(AtomicBool::new(false));
    let overflow_signal = Arc::new(Notify::new());
    let disconnected = Arc::new(AtomicBool::new(false));
    let queue_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let listener_overflow = overflow.clone();
    let listener_signal = overflow_signal.clone();
    let listener_disconnected = disconnected.clone();
    let listener: ws::EventListener = Box::new(move |event| {
        let mark_overflow = || {
            listener_overflow.store(true, Ordering::Release);
            listener_signal.notify_one();
        };
        let event = match ServerEvent::try_from(event) {
            Ok(event) => event,
            // Unknown server messages are not acknowledged as application data.
            Err(_) => return,
        };
        match event {
            ServerEvent::IncomingMessage {
                envelope,
                server_delivery_timestamp,
                send_ack,
                ..
            } => {
                if listener_overflow.load(Ordering::Acquire) || envelope.len() > MAX_ENVELOPE {
                    mark_overflow();
                    return;
                }
                let prior = queue_bytes.fetch_add(envelope.len(), Ordering::AcqRel);
                let packet = IncomingEnvelope {
                    bytes: envelope,
                    timestamp: server_delivery_timestamp,
                    ack: Some(send_ack),
                    queued_bytes: queue_bytes.clone(),
                };
                if prior + packet.bytes.len() > MAX_QUEUE_BYTES
                    || sender.try_send(MessagingEvent::Envelope(packet)).is_err()
                {
                    // Dropping an envelope does not send an ACK. The caller is
                    // told to reconnect, so the server can redeliver it.
                    mark_overflow();
                }
            }
            ServerEvent::QueueEmpty => {
                if sender.try_send(MessagingEvent::QueueEmpty).is_err() {
                    mark_overflow();
                }
            }
            ServerEvent::ServerTimestamp(timestamp) => {
                let _ = sender.try_send(MessagingEvent::ServerTimestamp(timestamp));
            }
            ServerEvent::Stopped(_) => {
                listener_disconnected.store(true, Ordering::Release);
                let _ = sender.try_send(MessagingEvent::Disconnected);
            }
            ServerEvent::Alerts(_) => {}
        }
    });
    (
        listener,
        EventQueue {
            receiver: Mutex::new(receiver),
            overflow,
            overflow_signal,
            disconnected,
        },
    )
}

/// A single authenticated upstream chat WebSocket and its associated HTTP/2
/// RPC connection. No messages or prekeys are uploaded merely by connecting.
pub struct MessagingConnection {
    connection: ChatConnection,
    rpc: Http2Client<GrpcBody>,
    events: EventQueue,
    environment: Environment,
    own_aci: Aci,
    own_device: DeviceId,
    aci_identity: PublicKey,
    pni_identity: Option<PublicKey>,
}

fn identity_public(serialized: &[u8]) -> Result<PublicKey> {
    let pair = IdentityKeyPair::try_from(serialized).map_err(|_| MessagingError::InvalidPreKeys)?;
    Ok(*pair.public_key())
}

impl MessagingConnection {
    pub async fn connect(account: &LinkedAccount) -> Result<Self> {
        let aci =
            Aci::parse_from_service_id_string(account.aci()).ok_or(MessagingError::InvalidInput)?;
        let device =
            DeviceId::try_from(account.device_id()).map_err(|_| MessagingError::InvalidInput)?;
        let aci_identity = identity_public(account.aci_identity())?;
        let pni_identity = account.pni_identity().map(identity_public).transpose()?;
        let headers = AuthenticatedChatHeaders {
            aci,
            device_id: device,
            password: account.password().into(),
            receive_stories: ReceiveStories::from(false),
            languages: LanguageList::default(),
        };
        let (listener, events) = event_queue();
        let connection = network::connect(
            account.environment(),
            CHAT_WEBSOCKET_PATH,
            Some(headers.into()),
            listener,
        )
        .await
        .map_err(link_error)?;
        Self::from_connection(
            connection,
            events,
            account.environment(),
            aci,
            device,
            aci_identity,
            pni_identity,
        )
    }

    fn from_connection(
        connection: ChatConnection,
        events: EventQueue,
        environment: Environment,
        own_aci: Aci,
        own_device: DeviceId,
        aci_identity: PublicKey,
        pni_identity: Option<PublicKey>,
    ) -> Result<Self> {
        let rpc = connection
            .shared_h2_connection()
            .ok_or(MessagingError::Unsupported)?;
        Ok(Self {
            connection,
            rpc,
            events,
            environment,
            own_aci,
            own_device,
            aci_identity,
            pni_identity,
        })
    }

    fn ready(&self) -> Result<()> {
        if self.events.disconnected.load(Ordering::Acquire) {
            Err(MessagingError::Disconnected)
        } else {
            Ok(())
        }
    }
    fn auth(&self) -> Result<Auth<Http2Client<GrpcBody>>> {
        self.ready()?;
        Ok(Auth(self.rpc.clone()))
    }

    fn identity(&self, kind: ServiceIdKind) -> Result<&PublicKey> {
        match kind {
            ServiceIdKind::Aci => Ok(&self.aci_identity),
            ServiceIdKind::Pni => self
                .pni_identity
                .as_ref()
                .ok_or(MessagingError::InvalidPreKeys),
        }
    }

    pub async fn receive(&self) -> Result<MessagingEvent> {
        let mut receiver = self.events.receiver.lock().await;
        loop {
            // Commit and ACK the buffered prefix before reconnecting. A large
            // backlog therefore makes progress over multiple connections.
            if let Ok(event) = receiver.try_recv() {
                return Ok(event);
            }
            if self.events.overflow.load(Ordering::Acquire) {
                drop(receiver);
                self.disconnect().await;
                return Err(MessagingError::QueueOverflow);
            }
            if self.events.disconnected.load(Ordering::Acquire) {
                return Err(MessagingError::Disconnected);
            }
            tokio::select! {
                event = receiver.recv() => return event.ok_or(MessagingError::Disconnected),
                _ = self.events.overflow_signal.notified() => {},
            }
        }
    }

    pub async fn disconnect(&self) {
        let _ = tokio::time::timeout(Duration::from_secs(4), self.connection.disconnect()).await;
    }

    pub async fn list_linked_devices(&self) -> Result<Vec<LinkedDevice>> {
        rpc(self.auth()?.get_devices(), false, impossible).await
    }

    pub async fn pre_key_counts(&self) -> Result<PreKeyCounts> {
        rpc(self.auth()?.get_pre_key_count(), false, impossible).await
    }

    /// This replaces the server's one-time EC key set. The protocol store
    /// must commit every private record before passing it to this method.
    pub async fn upload_one_time_ec(
        &self,
        identity: ServiceIdKind,
        records: &[PreKeyRecord],
    ) -> Result<()> {
        self.identity(identity)?;
        check_batch(records.len())?;
        let mut keys = Vec::with_capacity(records.len());
        let mut ids = HashSet::new();
        for record in records {
            let id = record.id().map_err(|_| MessagingError::InvalidPreKeys)?;
            check_id(u32::from(id), &mut ids)?;
            let public_key = record
                .public_key()
                .map_err(|_| MessagingError::InvalidPreKeys)?;
            let private_key = record
                .private_key()
                .map_err(|_| MessagingError::InvalidPreKeys)?;
            if private_key
                .public_key()
                .map_err(|_| MessagingError::InvalidPreKeys)?
                != public_key
            {
                return Err(MessagingError::InvalidPreKeys);
            }
            keys.push((id, public_key));
        }
        let public = keys.iter().map(|(key_id, public_key)| PublicEcPreKey {
            key_id: *key_id,
            public_key,
        });
        rpc(
            self.auth()?.set_one_time_ec_pre_keys(identity, public),
            true,
            impossible,
        )
        .await
    }

    pub async fn upload_one_time_kyber(
        &self,
        identity: ServiceIdKind,
        records: &[KyberPreKeyRecord],
    ) -> Result<()> {
        let signer = self.identity(identity)?;
        check_batch(records.len())?;
        let mut ids = HashSet::new();
        let mut keys = Vec::with_capacity(records.len());
        for record in records {
            let id = record.id().map_err(|_| MessagingError::InvalidPreKeys)?;
            check_id(u32::from(id), &mut ids)?;
            let key = record
                .public_key()
                .map_err(|_| MessagingError::InvalidPreKeys)?;
            let signature = record
                .signature()
                .map_err(|_| MessagingError::InvalidPreKeys)?;
            record
                .key_pair()
                .map_err(|_| MessagingError::InvalidPreKeys)?;
            if !signer.verify_signature(&key.serialize(), &signature) {
                return Err(MessagingError::InvalidPreKeys);
            }
            keys.push((id, key, signature));
        }
        let public = keys
            .iter()
            .map(|(key_id, public_key, signature)| PublicKemPreKey {
                key_id: *key_id,
                public_key,
                signature: Cow::Borrowed(signature),
            });
        rpc(
            self.auth()?.set_one_time_kem_pre_keys(identity, public),
            true,
            impossible,
        )
        .await
    }

    pub async fn upload_signed_ec(
        &self,
        identity: ServiceIdKind,
        record: &SignedPreKeyRecord,
    ) -> Result<()> {
        let signer = self.identity(identity)?;
        let id = record.id().map_err(|_| MessagingError::InvalidPreKeys)?;
        check_id(u32::from(id), &mut HashSet::new())?;
        let key = record
            .public_key()
            .map_err(|_| MessagingError::InvalidPreKeys)?;
        let signature = record
            .signature()
            .map_err(|_| MessagingError::InvalidPreKeys)?;
        let pair = record
            .key_pair()
            .map_err(|_| MessagingError::InvalidPreKeys)?;
        if pair
            .private_key
            .public_key()
            .map_err(|_| MessagingError::InvalidPreKeys)?
            != key
            || !signer.verify_signature(&key.serialize(), &signature)
        {
            return Err(MessagingError::InvalidPreKeys);
        }
        rpc(
            self.auth()?.set_signed_ec_pre_key(
                identity,
                PublicSignedEcPreKey {
                    key_id: id,
                    public_key: &key,
                    signature: Cow::Borrowed(&signature),
                },
            ),
            true,
            impossible,
        )
        .await
    }

    pub async fn upload_last_resort_kyber(
        &self,
        identity: ServiceIdKind,
        record: &KyberPreKeyRecord,
    ) -> Result<()> {
        let signer = self.identity(identity)?;
        let id = record.id().map_err(|_| MessagingError::InvalidPreKeys)?;
        check_id(u32::from(id), &mut HashSet::new())?;
        let key = record
            .public_key()
            .map_err(|_| MessagingError::InvalidPreKeys)?;
        let signature = record
            .signature()
            .map_err(|_| MessagingError::InvalidPreKeys)?;
        record
            .key_pair()
            .map_err(|_| MessagingError::InvalidPreKeys)?;
        if !signer.verify_signature(&key.serialize(), &signature) {
            return Err(MessagingError::InvalidPreKeys);
        }
        rpc(
            self.auth()?.set_last_resort_kem_pre_key(
                identity,
                PublicKemPreKey {
                    key_id: id,
                    public_key: &key,
                    signature: Cow::Borrowed(&signature),
                },
            ),
            true,
            impossible,
        )
        .await
    }

    pub async fn fetch_pre_keys(
        &self,
        target: ServiceId,
        device: Option<DeviceId>,
    ) -> Result<PreKeysResponse> {
        let device = device.map_or(DeviceSpecifier::AllDevices, DeviceSpecifier::Specific);
        // Fetching actually consumes remote one-time prekeys. Preserve a
        // deliberate session setup policy in the caller; no automatic retries.
        rpc(self.auth()?.get_pre_keys(target, device), false, |_| {
            MessagingError::NotFound
        })
        .await
    }

    pub async fn send_message(
        &self,
        target: ServiceId,
        timestamp: Timestamp,
        messages: &[DeviceMessage],
        urgent: bool,
    ) -> Result<()> {
        if target == ServiceId::from(self.own_aci) {
            return Err(MessagingError::InvalidInput);
        }
        let messages = checked_messages(messages, None)?;
        rpc(
            self.auth()?
                .send_message(target, timestamp, &messages, false, urgent),
            true,
            |failure| match failure {
                UnsealedSendFailure::ServiceIdNotFound => MessagingError::NotFound,
                UnsealedSendFailure::MismatchedDevices(mismatch) => {
                    mismatch_error(target, mismatch)
                }
            },
        )
        .await
    }

    /// Send an encrypted sync request or sync transcript to the account's
    /// other devices. The caller prepares the actual Signal Content payload.
    pub async fn send_sync(
        &self,
        timestamp: Timestamp,
        messages: &[DeviceMessage],
        urgent: bool,
    ) -> Result<()> {
        let messages = checked_messages(messages, Some(self.own_device))?;
        rpc(
            self.auth()?.send_sync_message(timestamp, &messages, urgent),
            true,
            |failure| mismatch_error(self.own_aci.into(), failure),
        )
        .await
    }

    /// Resolve an explicitly selected contact identifier. Local service IDs
    /// need no network lookup. Usernames use an anonymous chat connection and
    /// E.164 numbers use Signal's attested private contact discovery service.
    pub async fn resolve_recipient(&self, input: &str) -> Result<ServiceId> {
        let input = input.trim();
        if input.is_empty() || input.len() > 128 {
            return Err(MessagingError::InvalidInput);
        }
        if let Some(aci) = input.strip_prefix("ACI:") {
            return Aci::parse_from_service_id_string(aci)
                .map(ServiceId::from)
                .ok_or(MessagingError::InvalidInput);
        }
        if let Some(id) = ServiceId::parse_from_service_id_string(input) {
            return Ok(id);
        }
        if let Some(digits) = input.strip_prefix('+') {
            if !(2..=15).contains(&digits.len())
                || digits.starts_with('0')
                || !digits.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(MessagingError::InvalidInput);
            }
            let phone: E164 = input.parse().map_err(|_| MessagingError::InvalidInput)?;
            tokio::time::timeout(DISCOVERY_TIMEOUT, self.discover_phone(phone))
                .await
                .map_err(|_| MessagingError::Timeout)?
        } else {
            let username = usernames::Username::new(input.strip_prefix('@').unwrap_or(input))
                .map_err(|_| MessagingError::InvalidInput)?;
            tokio::time::timeout(DISCOVERY_TIMEOUT, self.discover_username(&username))
                .await
                .map_err(|_| MessagingError::Timeout)?
        }
    }

    async fn discover_username(&self, username: &usernames::Username) -> Result<ServiceId> {
        self.ready()?;
        let connection = network::connect(
            self.environment,
            CHAT_WEBSOCKET_PATH,
            Some(
                UnauthenticatedChatHeaders {
                    languages: LanguageList::default(),
                }
                .into(),
            ),
            Box::new(|_| {}),
        )
        .await
        .map_err(link_error)?;
        let anonymous = Unauth(
            connection
                .shared_h2_connection()
                .ok_or(MessagingError::Unsupported)?,
        );
        let result = rpc(
            anonymous.look_up_username_hash(&username.hash()),
            false,
            impossible,
        )
        .await;
        let _ = tokio::time::timeout(Duration::from_secs(3), connection.disconnect()).await;
        result?.map(ServiceId::from).ok_or(MessagingError::NotFound)
    }

    async fn discover_phone(&self, phone: E164) -> Result<ServiceId> {
        self.ready()?;
        // The official generated authenticated RPC issues an opaque directory
        // credential. The queried number is sent only inside the attested CDSI connection.
        let mut client = CredentialsClient::new(self.rpc.clone());
        let creds = client
            .get_external_service_credentials(GetExternalServiceCredentialsRequest {
                external_service: ExternalServiceType::Directory.into(),
            })
            .await
            .map_err(|_| MessagingError::Network)?
            .into_inner();
        let auth = DirectoryAuth(HeaderAuth {
            username: creds.username,
            password: creds.password,
        });
        if auth.0.username.is_empty() || auth.0.password.is_empty() {
            return Err(MessagingError::Network);
        }
        let environment = self.environment.upstream();
        let network_change = no_network_change_events();
        let resolver = DnsResolver::new_with_static_fallback(
            environment.static_fallback(StaticIpOrder::HARDCODED),
            &network_change,
        );
        let state = ConnectState::new(SUGGESTED_CONNECT_CONFIG);
        let config = &environment.cdsi.domain_config.connect;
        let resources = ConnectionResources {
            connect_state: &state,
            dns_resolver: &resolver,
            network_change_event: &network_change,
            confirmation_header_name: config.confirmation_header_name.map(HeaderName::from_static),
        };
        let cdsi = CdsiConnection::connect_with(
            resources,
            config.service,
            DirectOrProxyProvider::direct(
                environment
                    .cdsi
                    .enclave_websocket_provider(EnableDomainFronting::No),
            ),
            environment.cdsi.ws_config,
            &environment.cdsi.params,
            &auth.0,
        )
        .await
        .map_err(cdsi_error)?;
        let (_, remaining) = cdsi
            .send_request(LookupRequest {
                new_e164s: vec![phone],
                ..Default::default()
            })
            .await
            .map_err(cdsi_error)?;
        let response = remaining.collect().await.map_err(cdsi_error)?;
        if response.records.len() > 1 || response.records.iter().any(|record| record.e164 != phone)
        {
            return Err(MessagingError::Network);
        }
        let record = response
            .records
            .into_iter()
            .next()
            .ok_or(MessagingError::NotFound)?;
        record
            .aci
            .map(ServiceId::from)
            .or_else(|| record.pni.map(ServiceId::from))
            .ok_or(MessagingError::NotFound)
    }

    /// Retrieve encrypted attachment bytes from Signal's pinned transit CDN.
    /// The attachment's decryption key stays in the caller's protocol store.
    /// No account password or Basic auth is sent to the CDN.
    pub async fn download_attachment(
        &self,
        cdn_number: u32,
        cdn_key: Option<&str>,
        cdn_id: Option<u64>,
    ) -> Result<Vec<u8>> {
        self.ready()?;
        let host = cdn_host(self.environment, cdn_number)?;
        let path = attachment_path(cdn_key, cdn_id)?;
        tokio::time::timeout(Duration::from_secs(60), download_cdn(host, &path))
            .await
            .map_err(|_| MessagingError::Timeout)?
    }
}

struct DirectoryAuth(HeaderAuth);
impl Drop for DirectoryAuth {
    fn drop(&mut self) {
        self.0.username.zeroize();
        self.0.password.zeroize();
    }
}

fn cdsi_error(error: libsignal_net::cdsi::LookupError) -> MessagingError {
    match error {
        libsignal_net::cdsi::LookupError::RateLimited(retry) => MessagingError::RateLimited {
            retry_after_seconds: retry.retry_after_seconds,
        },
        _ => MessagingError::Network,
    }
}

fn cdn_host(environment: Environment, cdn_number: u32) -> Result<&'static str> {
    match (environment, cdn_number) {
        (Environment::Production, 0) => Ok("cdn.signal.org"),
        (Environment::Production, 2) => Ok("cdn2.signal.org"),
        (Environment::Production, 3) => Ok("cdn3.signal.org"),
        (Environment::Staging, 0) => Ok("cdn-staging.signal.org"),
        (Environment::Staging, 2) => Ok("cdn2-staging.signal.org"),
        (Environment::Staging, 3) => Ok("cdn3-staging.signal.org"),
        _ => Err(MessagingError::InvalidInput),
    }
}

fn attachment_path(key: Option<&str>, id: Option<u64>) -> Result<String> {
    let component = match (key, id) {
        (Some(key), None)
            if !key.is_empty()
                && key != "."
                && key != ".."
                && key.len() <= 512
                && !key.chars().any(char::is_control) =>
        {
            percent_encoding::utf8_percent_encode(key, percent_encoding::NON_ALPHANUMERIC)
                .to_string()
        }
        (None, Some(id)) if id != 0 => id.to_string(),
        _ => return Err(MessagingError::InvalidInput),
    };
    Ok(format!("/attachments/{component}"))
}

async fn connect_cdn(host: &'static str) -> Result<Http2Client<http_body_util::Full<Bytes>>> {
    let network_change = no_network_change_events();
    let dns = DnsResolver::new(&network_change);
    let addresses = dns
        .lookup_ip(host)
        .await
        .map_err(|_| MessagingError::Network)?;
    // Signal Desktop default configuration pins precisely this Signal RSA CA.
    let certs = RootCertificates::FromDer(Cow::Borrowed(include_bytes!(
        "../../libsignal/rust/net/res/signal.cer"
    )));
    for address in addresses {
        let tcp = match StatelessTcp
            .connect_over(
                (),
                TcpRoute {
                    address,
                    port: NonZeroU16::new(443).unwrap(),
                    override_nagle_algorithm: OverrideNagleAlgorithm::UseSystemDefault,
                },
                "signal-attachment",
            )
            .await
        {
            Ok(tcp) => tcp,
            Err(_) => continue,
        };
        let tls = match StatelessTls
            .connect_over(
                tcp,
                TlsRouteFragment {
                    root_certs: certs.clone(),
                    sni: Host::Domain(host.into()),
                    alpn: Some(Alpn::Http2),
                    min_protocol_version: None,
                },
                "signal-attachment",
            )
            .await
        {
            Ok(tls) => tls,
            Err(_) => continue,
        };
        if tls.ssl().selected_alpn_protocol() != Some(b"h2") {
            continue;
        }
        let h2 = match Http2Connector::new()
            .connect_over(
                tls,
                HttpRouteFragment {
                    host_header: host.into(),
                    path_prefix: "".into(),
                    http_version: Some(HttpVersion::Http2),
                    front_name: None,
                },
                "signal-attachment",
            )
            .await
        {
            Ok(h2) => h2,
            Err(_) => continue,
        };
        return Ok(h2);
    }
    Err(MessagingError::Network)
}

async fn download_cdn(host: &'static str, path: &str) -> Result<Vec<u8>> {
    let h2 = connect_cdn(host).await?;
    let mut client = AggregatingHttp2Client::new(h2, MAX_CONTACT_BLOB);
    let (parts, body) = client.send_request_aggregate_response(
        path.parse().map_err(|_| MessagingError::InvalidInput)?, Method::GET, HeaderMap::new(), Bytes::new(),
    ).await.map_err(|_| MessagingError::Network)?;
    match parts.status.as_u16() {
        200 if !body.is_empty() && body.len() <= MAX_CONTACT_BLOB => Ok(body.to_vec()),
        404 => Err(MessagingError::NotFound),
        _ => Err(MessagingError::Network),
    }
}

/// Streaming read-only archive GET over the same fixed CDN routes as contact
/// attachments. The caller validates response range and archive integrity.
/// No account password, redirects, or caller-supplied origin are accepted.
pub struct HistoryCdnResponse {
    pub response: http::Response<hyper::body::Incoming>,
    _connection: Http2Client<http_body_util::Full<Bytes>>,
}

pub async fn history_cdn_get(environment: Environment, cdn_number:u32, key:&str, offset:u64, if_range:Option<&str>) -> Result<HistoryCdnResponse> {
    let host = cdn_host(environment,cdn_number)?;
    let path = attachment_path(Some(key),None)?;
    let mut request = http::Request::builder().method(Method::GET).uri(path)
        .header(http::header::ACCEPT_ENCODING,"identity");
    if offset != 0 {
        request = request.header(http::header::RANGE,format!("bytes={offset}-"));
        if let Some(etag) = if_range {
            if etag.len() > 256 || !etag.starts_with('"') || !etag.ends_with('"') || etag.chars().any(char::is_control) { return Err(MessagingError::InvalidInput); }
            request = request.header(http::header::IF_RANGE,etag);
        }
    }
    let request = request.body(http_body_util::Full::new(Bytes::new())).map_err(|_| MessagingError::InvalidInput)?;
    tokio::time::timeout(Duration::from_secs(45), async {
        let mut client = connect_cdn(host).await?;
        client.ready().await.map_err(|_| MessagingError::Network)?;
        let response = client.send_request(request).await.map_err(|_| MessagingError::Network)?;
        Ok(HistoryCdnResponse { response, _connection:client })
    }).await.map_err(|_| MessagingError::Timeout)?
}

fn check_batch(count: usize) -> Result<()> {
    if (1..=100).contains(&count) {
        Ok(())
    } else {
        Err(MessagingError::InvalidPreKeys)
    }
}

fn check_id(id: u32, ids: &mut HashSet<u32>) -> Result<()> {
    if id == 0 || id > i32::MAX as u32 || !ids.insert(id) {
        Err(MessagingError::InvalidPreKeys)
    } else {
        Ok(())
    }
}

fn checked_messages(
    messages: &[DeviceMessage],
    excluded: Option<DeviceId>,
) -> Result<Vec<SingleOutboundMessage<&CiphertextMessage>>> {
    if messages.is_empty() || messages.len() > 127 {
        return Err(MessagingError::InvalidInput);
    }
    let mut seen = HashSet::new();
    let mut contents = Vec::with_capacity(messages.len());
    let mut total = 0usize;
    for message in messages {
        if excluded == Some(message.device_id)
            || !seen.insert(message.device_id)
            || !(1..=0x3fff).contains(&message.registration_id)
            || message.ciphertext.serialize().is_empty()
            || message.ciphertext.serialize().len() > MAX_MESSAGE
            || !matches!(
                message.ciphertext.message_type(),
                CiphertextMessageType::Whisper | CiphertextMessageType::PreKey
            )
        {
            return Err(MessagingError::InvalidInput);
        }
        total += message.ciphertext.serialize().len();
        if total > 4 * 1024 * 1024 {
            return Err(MessagingError::InvalidInput);
        }
        contents.push(SingleOutboundMessage {
            device_id: message.device_id,
            registration_id: message.registration_id,
            contents: &message.ciphertext,
        });
    }
    Ok(contents)
}

fn mismatch_error(target: ServiceId, error: MismatchedDeviceError) -> MessagingError {
    if error.account != target {
        return MessagingError::Uncertain;
    }
    MessagingError::MismatchedDevices {
        missing: error.missing_devices,
        extra: error.extra_devices,
        stale: error.stale_devices,
    }
}
