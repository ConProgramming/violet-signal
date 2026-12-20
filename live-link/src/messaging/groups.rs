//! Authenticated Signal GroupV2 snapshot retrieval and creation. Membership is
//! decrypted from the group service, never inferred from message recipients.
use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use libsignal_core::Pni;
use prost::{Message, Oneof};
use rand::RngCore;
use serde::Deserialize;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;
use zkgroup::{
    ServerPublicParams,
    auth::{AuthCredentialWithPni, AuthCredentialWithPniResponse},
    groups::{GroupMasterKey, GroupSecretParams, UuidCiphertext},
    profiles::{ExpiringProfileKeyCredential, ProfileKey},
};

const DAY_SECONDS: u64 = 86_400;
const MAX_GROUP_RESPONSE: usize = 2 * 1024 * 1024;
const MAX_MEMBERS: usize = 1000;

/// Bound an explicitly selected group to an affordable initial fanout.
pub const MAX_CREATE_MEMBERS: usize = 16;
pub const MAX_CREATE_TITLE_BYTES: usize = 64;

/// Profile keys learned from authenticated direct messages; no arbitrary
/// service identity is accepted as an eligible full member by the caller.
pub struct GroupCreateMember {
    pub service_id: ServiceId,
    pub profile_key: Zeroizing<[u8; 32]>,
}

/// Read-only profile credentials, authentication and group encryption have
/// succeeded. The caller must persist its attempted marker before submitting.
pub struct PreparedGroupCreation {
    body: Bytes,
    headers: HeaderMap,
}

#[derive(Clone)]
pub struct GroupMember {
    pub service_id: ServiceId,
    pub administrator: bool,
    pub joined_revision: u32,
}

#[derive(Clone)]
pub struct GroupSnapshot {
    pub group_id: [u8; 32],
    pub title: String,
    pub revision: u32,
    pub members: Vec<GroupMember>,
    pub announcements_only: bool,
    pub terminated: bool,
    pub disappearing_seconds: u32,
    /// Exact create defaults and the absence of any unselected pending members.
    pub creation_policy_matches: bool,
}

impl Drop for GroupSnapshot {
    fn drop(&mut self) {
        self.title.zeroize();
    }
}

#[derive(Message)]
struct GroupResponse {
    #[prost(message, optional, tag = "1")]
    group: Option<Group>,
}

#[derive(Message)]
struct Group {
    #[prost(bytes, tag = "1")]
    public_key: Vec<u8>,
    #[prost(bytes, tag = "2")]
    encrypted_title: Vec<u8>,
    #[prost(bytes, tag = "4")]
    encrypted_timer: Vec<u8>,
    #[prost(message, optional, tag = "5")]
    access_control: Option<AccessControl>,
    #[prost(uint32, tag = "6")]
    revision: u32,
    #[prost(message, repeated, tag = "7")]
    members: Vec<Member>,
    #[prost(bytes, repeated, tag = "8")]
    pending_profile_keys: Vec<Vec<u8>>,
    #[prost(bytes, repeated, tag = "9")]
    pending_approvals: Vec<Vec<u8>>,
    #[prost(bytes, tag = "10")]
    invite_link_password: Vec<u8>,
    #[prost(bytes, repeated, tag = "13")]
    banned_members: Vec<Vec<u8>>,
    #[prost(bool, tag = "12")]
    announcements_only: bool,
    #[prost(bool, tag = "14")]
    terminated: bool,
}

#[derive(Message)]
struct CreateGroup {
    #[prost(bytes, tag = "1")]
    public_key: Vec<u8>,
    #[prost(bytes, tag = "2")]
    encrypted_title: Vec<u8>,
    #[prost(message, optional, tag = "5")]
    access_control: Option<AccessControl>,
    #[prost(message, repeated, tag = "7")]
    members: Vec<CreateMember>,
}

#[derive(Message)]
struct AccessControl {
    #[prost(int32, tag = "1")]
    attributes: i32,
    #[prost(int32, tag = "2")]
    members: i32,
    #[prost(int32, tag = "3")]
    add_from_invite_link: i32,
    #[prost(int32, tag = "4")]
    member_label: i32,
}

#[derive(Message)]
struct CreateMember {
    #[prost(int32, tag = "2")]
    role: i32,
    #[prost(bytes, tag = "4")]
    presentation: Vec<u8>,
}

#[derive(Message)]
struct Member {
    #[prost(bytes, tag = "1")]
    encrypted_id: Vec<u8>,
    #[prost(int32, tag = "2")]
    role: i32,
    #[prost(uint32, tag = "5")]
    joined_revision: u32,
}

#[derive(Message)]
struct Attribute {
    #[prost(oneof = "AttributeValue", tags = "1, 2, 3, 4")]
    value: Option<AttributeValue>,
}

#[derive(Oneof)]
enum AttributeValue {
    #[prost(string, tag = "1")]
    Title(String),
    #[prost(bytes, tag = "2")]
    Avatar(Vec<u8>),
    #[prost(uint32, tag = "3")]
    Timer(u32),
    #[prost(string, tag = "4")]
    Description(String),
}

#[derive(Deserialize)]
struct Credentials {
    pni: Option<String>,
    credentials: Vec<Credential>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Credential {
    redemption_time: u64,
    credential: String,
}

impl Drop for Credential {
    fn drop(&mut self) {
        self.credential.zeroize();
    }
}

fn group_params(master_key: &[u8; 32]) -> GroupSecretParams {
    GroupSecretParams::derive_from_master_key(GroupMasterKey::new(*master_key))
}

fn server_params(environment: Environment) -> Result<ServerPublicParams> {
    // Public verification parameters from the official pinned Desktop
    // configurations. These are not an account secret or signing key.
    let encoded = match environment {
        Environment::Production => include_str!("group-server-production.b64"),
        Environment::Staging => include_str!("group-server-staging.b64"),
    };
    let bytes = STANDARD
        .decode(encoded.trim())
        .map_err(|_| MessagingError::Rejected)?;
    zkgroup::deserialize(&bytes).map_err(|_| MessagingError::Rejected)
}

fn redemption_day() -> Result<u64> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| MessagingError::InvalidInput)?
        .as_secs();
    Ok(now - now % DAY_SECONDS)
}

fn authenticate_credential(
    body: &[u8],
    aci: Aci,
    expected_pni: Pni,
    day: u64,
    params: &ServerPublicParams,
) -> Result<AuthCredentialWithPni> {
    let mut decoded: Credentials =
        serde_json::from_slice(body).map_err(|_| MessagingError::Rejected)?;
    let remote = decoded.pni.take().ok_or(MessagingError::Unsupported)?;
    let remote = if remote.starts_with("PNI:") {
        remote
    } else {
        format!("PNI:{remote}")
    };
    if Pni::parse_from_service_id_string(&remote) != Some(expected_pni) {
        return Err(MessagingError::Rejected);
    }
    let mut matching = decoded
        .credentials
        .iter()
        .filter(|item| item.redemption_time == day);
    let credential = matching.next().ok_or(MessagingError::Rejected)?;
    if matching.next().is_some() {
        return Err(MessagingError::Rejected);
    }
    let bytes = Zeroizing::new(
        STANDARD
            .decode(&credential.credential)
            .map_err(|_| MessagingError::Rejected)?,
    );
    AuthCredentialWithPniResponse::new(&bytes)
        .map_err(|_| MessagingError::Rejected)?
        .receive(
            params,
            aci,
            expected_pni,
            zkgroup::Timestamp::from_epoch_seconds(day),
        )
        .map_err(|_| MessagingError::Rejected)
}

fn attribute(secret: &GroupSecretParams, ciphertext: &[u8]) -> Result<Attribute> {
    let plain = Zeroizing::new(
        secret
            .decrypt_blob_with_padding(ciphertext)
            .map_err(|_| MessagingError::Rejected)?,
    );
    Attribute::decode(plain.as_slice()).map_err(|_| MessagingError::Rejected)
}

fn decode_snapshot(master_key: &[u8; 32], body: &[u8]) -> Result<GroupSnapshot> {
    if body.is_empty() || body.len() > MAX_GROUP_RESPONSE {
        return Err(MessagingError::Rejected);
    }
    let secret = group_params(master_key);
    let group = GroupResponse::decode(body)
        .map_err(|_| MessagingError::Rejected)?
        .group
        .ok_or(MessagingError::Rejected)?;
    if group.public_key != zkgroup::serialize(&secret.get_public_params())
        || group.members.len() > MAX_MEMBERS
    {
        return Err(MessagingError::Rejected);
    }
    let title = if group.encrypted_title.is_empty() {
        "Signal group".to_owned()
    } else {
        match attribute(&secret, &group.encrypted_title)?.value {
            Some(AttributeValue::Title(title)) if !title.is_empty() && title.len() <= 1024 => title,
            _ => return Err(MessagingError::Rejected),
        }
    };
    let disappearing_seconds = if group.encrypted_timer.is_empty() {
        0
    } else {
        match attribute(&secret, &group.encrypted_timer)?.value {
            Some(AttributeValue::Timer(seconds)) => seconds,
            _ => return Err(MessagingError::Rejected),
        }
    };
    let mut ids = HashSet::new();
    let mut members = Vec::with_capacity(group.members.len());
    for member in group.members {
        let ciphertext: UuidCiphertext =
            zkgroup::deserialize(&member.encrypted_id).map_err(|_| MessagingError::Rejected)?;
        let service_id = secret
            .decrypt_service_id(ciphertext)
            .map_err(|_| MessagingError::Rejected)?;
        if service_id.kind() != ServiceIdKind::Aci
            || service_id.raw_uuid().is_nil()
            || !ids.insert(service_id)
            || !matches!(member.role, 1 | 2)
            || member.joined_revision > group.revision
        {
            return Err(MessagingError::Rejected);
        }
        members.push(GroupMember {
            service_id,
            administrator: member.role == 2,
            joined_revision: member.joined_revision,
        });
    }
    members.sort_by_key(|member| member.service_id.service_id_string());
    Ok(GroupSnapshot {
        group_id: secret.get_group_identifier(),
        title,
        revision: group.revision,
        members,
        announcements_only: group.announcements_only,
        terminated: group.terminated,
        disappearing_seconds,
        creation_policy_matches: group.pending_profile_keys.is_empty()
            && group.pending_approvals.is_empty()
            && group.invite_link_password.is_empty()
            && group.banned_members.is_empty()
            && group.access_control.as_ref().is_some_and(|control| {
                control.attributes == 2
                    && control.members == 2
                    && control.add_from_invite_link == 4
                    && control.member_label == 2
            }),
    })
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 15) as usize] as char);
    }
    output
}

fn group_http_error(status: StatusCode) -> MessagingError {
    match status.as_u16() {
        403 | 404 => MessagingError::NotFound,
        408 | 425 | 429 | 500..=599 => MessagingError::Network,
        _ => MessagingError::Rejected,
    }
}

fn creation_body(
    master_key: &[u8; 32],
    title: &str,
    own: Aci,
    credentials: &[ExpiringProfileKeyCredential],
    params: &ServerPublicParams,
) -> Result<Bytes> {
    if title.trim().is_empty()
        || title.len() > MAX_CREATE_TITLE_BYTES
        || title.chars().any(char::is_control)
        || master_key.iter().all(|byte| *byte == 0)
        || !(2..=MAX_CREATE_MEMBERS).contains(&credentials.len())
    {
        return Err(MessagingError::InvalidInput);
    }
    let mut ids = HashSet::new();
    if credentials
        .iter()
        .any(|credential| !ids.insert(credential.aci()))
        || !ids.contains(&own)
    {
        return Err(MessagingError::InvalidInput);
    }
    let secret = group_params(master_key);
    let plain = Zeroizing::new(
        Attribute {
            value: Some(AttributeValue::Title(title.to_owned())),
        }
        .encode_to_vec(),
    );
    let mut randomness = [0u8; 32];
    rand::rng().fill_bytes(&mut randomness);
    let encrypted_title = secret.encrypt_blob_with_padding(randomness, &plain, 16);
    let members = credentials
        .iter()
        .map(|credential| {
            rand::rng().fill_bytes(&mut randomness);
            let presentation = params.create_expiring_profile_key_credential_presentation(
                randomness,
                secret,
                *credential,
            );
            CreateMember {
                role: if credential.aci() == own { 2 } else { 1 },
                presentation: zkgroup::serialize(&presentation),
            }
        })
        .collect();
    // Revision zero, no avatar, timers, invite link, announcements or pending
    // members. Preserve the official Desktop defaults for these access roles.
    Ok(Bytes::from(
        CreateGroup {
            public_key: zkgroup::serialize(&secret.get_public_params()),
            encrypted_title,
            access_control: Some(AccessControl {
                attributes: 2,
                members: 2,
                add_from_invite_link: 4,
                member_label: 2,
            }),
            members,
        }
        .encode_to_vec(),
    ))
}

impl MessagingConnection {
    async fn group_auth_headers(
        &self,
        master_key: &[u8; 32],
        account_pni: Option<&str>,
    ) -> Result<HeaderMap> {
        self.ready()?;
        let pni = account_pni
            .and_then(Pni::parse_from_service_id_string)
            .ok_or(MessagingError::Unsupported)?;
        let day = redemption_day()?;
        let path = format!(
            "/v1/certificate/auth/group?redemptionStartSeconds={day}&redemptionEndSeconds={}&v101=true&zkcCredential=true",
            day + DAY_SECONDS
        );
        let response = self
            .connection
            .send(
                libsignal_net::chat::Request {
                    method: Method::GET,
                    path: path.parse().map_err(|_| MessagingError::InvalidInput)?,
                    headers: HeaderMap::new(),
                    body: None,
                },
                REQUEST_TIMEOUT,
            )
            .await
            .map_err(|_| MessagingError::Network)?;
        if response.status != StatusCode::OK {
            return Err(group_http_error(response.status));
        }
        let body = Zeroizing::new(response.body.ok_or(MessagingError::Rejected)?.to_vec());
        if body.len() > MAX_GROUP_RESPONSE {
            return Err(MessagingError::Rejected);
        }
        let params = server_params(self.environment)?;
        let credential = authenticate_credential(&body, self.own_aci, pni, day, &params)?;
        let secret = group_params(master_key);
        let mut randomness = [0u8; 32];
        rand::rng().fill_bytes(&mut randomness);
        let presentation = credential.present(&params, &secret, randomness);
        let public_hex = lower_hex(&zkgroup::serialize(&secret.get_public_params()));
        let presentation_bytes = Zeroizing::new(zkgroup::serialize(&presentation));
        let presentation_hex = Zeroizing::new(lower_hex(&presentation_bytes));
        let auth_pair = Zeroizing::new(format!("{public_hex}:{}", presentation_hex.as_str()));
        let auth = Zeroizing::new(STANDARD.encode(auth_pair.as_bytes()));
        let authorization = Zeroizing::new(format!("Basic {}", auth.as_str()));
        let mut header = http::HeaderValue::from_str(&authorization)
            .map_err(|_| MessagingError::InvalidInput)?;
        header.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.insert(http::header::AUTHORIZATION, header);
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/x-protobuf"),
        );
        Ok(headers)
    }

    async fn group_storage(
        &self,
        method: Method,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<(StatusCode, Bytes)> {
        let mutating = method == Method::PUT;
        let host = match self.environment {
            Environment::Production => "storage.signal.org",
            Environment::Staging => "storage-staging.signal.org",
        };
        let h2 = tokio::time::timeout(REQUEST_TIMEOUT, connect_cdn(host))
            .await
            .map_err(|_| MessagingError::Timeout)??;
        let mut client = AggregatingHttp2Client::new(h2, MAX_GROUP_RESPONSE);
        let (parts, body) = tokio::time::timeout(
            REQUEST_TIMEOUT,
            client.send_request_aggregate_response(
                "/v2/groups".parse().expect("fixed group path"),
                method,
                headers,
                body,
            ),
        )
        .await
        .map_err(|_| {
            if mutating {
                MessagingError::Uncertain
            } else {
                MessagingError::Timeout
            }
        })?
        .map_err(|_| {
            if mutating {
                MessagingError::Uncertain
            } else {
                MessagingError::Network
            }
        })?;
        Ok((parts.status, body))
    }

    /// Fetch current membership from the fixed pinned storage origin.
    pub async fn fetch_group_state(
        &self,
        master_key: &[u8; 32],
        account_pni: Option<&str>,
    ) -> Result<GroupSnapshot> {
        let headers = self.group_auth_headers(master_key, account_pni).await?;
        let (status, body) = self
            .group_storage(Method::GET, headers, Bytes::new())
            .await?;
        match status.as_u16() {
            200 => decode_snapshot(master_key, &body),
            _ => Err(group_http_error(status)),
        }
    }

    /// Retrieve real, expiring profile credentials via the pinned libsignal
    /// anonymous RPC. This stage performs no group mutation.
    pub async fn prepare_group_creation(
        &self,
        master_key: &[u8; 32],
        account_pni: Option<&str>,
        title: &str,
        members: &[GroupCreateMember],
    ) -> Result<PreparedGroupCreation> {
        self.ready()?;
        let mut ids = HashSet::new();
        if !(2..=MAX_CREATE_MEMBERS).contains(&members.len())
            || members.iter().any(|member| {
                member.service_id.kind() != ServiceIdKind::Aci
                    || member.service_id.raw_uuid().is_nil()
                    || member.profile_key.iter().all(|byte| *byte == 0)
                    || !ids.insert(member.service_id)
            })
            || !ids.contains(&ServiceId::Aci(self.own_aci))
        {
            return Err(MessagingError::InvalidInput);
        }
        let params = server_params(self.environment)?;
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
        let result = async {
            let anonymous = Unauth(
                connection
                    .shared_h2_connection()
                    .ok_or(MessagingError::Unsupported)?,
            );
            let mut credentials = Vec::with_capacity(members.len());
            let mut randomness = [0u8; 32];
            for member in members {
                let ServiceId::Aci(aci) = member.service_id else {
                    return Err(MessagingError::InvalidInput);
                };
                rand::rng().fill_bytes(&mut randomness);
                let context = params.create_profile_key_credential_request_context(
                    randomness,
                    aci,
                    ProfileKey::create(*member.profile_key),
                );
                let credential = rpc(
                    anonymous.get_profile_key_credential(context, &params),
                    false,
                    |_| MessagingError::Rejected,
                )
                .await?;
                if credential.aci() != aci {
                    return Err(MessagingError::Rejected);
                }
                credentials.push(credential);
            }
            creation_body(master_key, title, self.own_aci, &credentials, &params)
        }
        .await;
        let _ = tokio::time::timeout(Duration::from_secs(3), connection.disconnect()).await;
        let body = result?;
        let headers = self.group_auth_headers(master_key, account_pni).await?;
        Ok(PreparedGroupCreation { body, headers })
    }

    /// Call only after the exact durable group intent is marked attempted.
    /// The caller must follow with a fresh GET, including after uncertain PUT.
    pub async fn submit_group_creation(&self, prepared: PreparedGroupCreation) -> Result<()> {
        self.ready()?;
        let (status, _) = self
            .group_storage(Method::PUT, prepared.headers, prepared.body)
            .await?;
        match status.as_u16() {
            200 | 201 => Ok(()),
            _ => Err(group_http_error(status)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zkgroup::{ServerSecretParams, auth::AuthCredentialWithPniZkcResponse};

    fn aci(n: u8) -> Aci {
        Aci::from(uuid::Uuid::from_bytes([n; 16]))
    }
    fn pni(n: u8) -> Pni {
        Pni::from(uuid::Uuid::from_bytes([n; 16]))
    }

    #[test]
    fn group_service_transient_errors_keep_pending_group_work() {
        for status in [408, 425, 429, 500, 503] {
            assert!(matches!(
                group_http_error(StatusCode::from_u16(status).unwrap()),
                MessagingError::Network
            ));
        }
        assert!(matches!(
            group_http_error(StatusCode::FORBIDDEN),
            MessagingError::NotFound
        ));
        assert!(matches!(
            group_http_error(StatusCode::UNAUTHORIZED),
            MessagingError::Rejected
        ));
    }

    #[test]
    fn live_group_credential_format_is_bound_to_account_day_and_group() {
        server_params(Environment::Production).unwrap();
        server_params(Environment::Staging).unwrap();
        let server = ServerSecretParams::generate([31; 32]);
        let public = server.get_public_params();
        let day = 86_400 * 20_000;
        let timestamp = zkgroup::Timestamp::from_epoch_seconds(day);
        let response =
            AuthCredentialWithPniResponse::Zkc(AuthCredentialWithPniZkcResponse::issue_credential(
                aci(2),
                pni(3),
                timestamp,
                &server,
                [4; 32],
            ));
        let raw = serde_json::to_vec(&serde_json::json!({
            "pni": uuid::Uuid::from_bytes([3;16]).to_string(),
            "credentials": [{ "redemptionTime": day, "credential": STANDARD.encode(zkgroup::serialize(&response)) }]
        })).unwrap();
        let verified = authenticate_credential(&raw, aci(2), pni(3), day, &public).unwrap();
        assert!(authenticate_credential(&raw, aci(9), pni(3), day, &public).is_err());
        assert!(authenticate_credential(&raw, aci(2), pni(9), day, &public).is_err());
        assert!(authenticate_credential(&raw, aci(2), pni(3), day + DAY_SECONDS, &public).is_err());
        let secret = group_params(&[8; 32]);
        let presentation = verified.present(&public, &secret, [5; 32]);
        server
            .verify_auth_credential_presentation(
                secret.get_public_params(),
                &presentation,
                timestamp,
            )
            .unwrap();
        assert!(
            server
                .verify_auth_credential_presentation(
                    group_params(&[9; 32]).get_public_params(),
                    &presentation,
                    timestamp
                )
                .is_err()
        );
    }

    #[test]
    fn creation_uses_real_profile_presentations_and_owner_only_admin() {
        use zkgroup::profiles::AnyProfileKeyCredentialPresentation;
        let server = ServerSecretParams::generate([41; 32]);
        let params = server.get_public_params();
        let day = 86_400 * 20_000;
        let time = zkgroup::Timestamp::from_epoch_seconds(day);
        let expiration = zkgroup::Timestamp::from_epoch_seconds(day + 2 * DAY_SECONDS);
        let profile_credential = |id: u8| {
            let key = ProfileKey::create([id + 31; 32]);
            let context =
                params.create_profile_key_credential_request_context([id + 41; 32], aci(id), key);
            let response = server
                .issue_expiring_profile_key_credential(
                    [id + 51; 32],
                    &context.get_request(),
                    aci(id),
                    key.get_commitment(aci(id)),
                    expiration,
                )
                .unwrap();
            params
                .receive_expiring_profile_key_credential(&context, &response, time)
                .unwrap()
        };
        let own = profile_credential(2);
        let peer = profile_credential(3);
        let group_key = [4; 32];
        let group = group_params(&group_key);
        let body =
            creation_body(&group_key, "Fixture group", aci(2), &[own, peer], &params).unwrap();
        let proto = CreateGroup::decode(body.as_ref()).unwrap();
        assert_eq!(
            proto.public_key,
            zkgroup::serialize(&group.get_public_params())
        );
        assert!(
            matches!(attribute(&group, &proto.encrypted_title).unwrap().value,
            Some(AttributeValue::Title(name)) if name == "Fixture group")
        );
        let access = proto.access_control.unwrap();
        assert_eq!(
            (
                access.attributes,
                access.members,
                access.add_from_invite_link,
                access.member_label
            ),
            (2, 2, 4, 2)
        );
        assert_eq!(proto.members.len(), 2);
        for (member, id) in proto.members.iter().zip([2, 3]) {
            let presentation =
                AnyProfileKeyCredentialPresentation::new(&member.presentation).unwrap();
            server
                .verify_profile_key_credential_presentation(
                    group.get_public_params(),
                    &presentation,
                    time,
                )
                .unwrap();
            assert_eq!(
                group
                    .decrypt_service_id(presentation.get_uuid_ciphertext())
                    .unwrap(),
                ServiceId::Aci(aci(id))
            );
            assert_eq!(member.role, if id == 2 { 2 } else { 1 });
            assert!(
                server
                    .verify_profile_key_credential_presentation(
                        group_params(&[5; 32]).get_public_params(),
                        &presentation,
                        time
                    )
                    .is_err()
            );
            assert!(
                server
                    .verify_profile_key_credential_presentation(
                        group.get_public_params(),
                        &presentation,
                        expiration
                    )
                    .is_err()
            );
        }
        assert!(creation_body(&group_key, "Fixture group", aci(2), &[own, own], &params).is_err());
        assert!(creation_body(&group_key, "Fixture group", aci(9), &[own, peer], &params).is_err());
        assert!(creation_body(&group_key, "\n", aci(2), &[own, peer], &params).is_err());
    }

    #[test]
    fn encrypted_group_response_checks_every_member_and_attribute() {
        let key = [8; 32];
        let secret = group_params(&key);
        let title = Attribute {
            value: Some(AttributeValue::Title("Synthetic group".into())),
        }
        .encode_to_vec();
        let timer = Attribute {
            value: Some(AttributeValue::Timer(0)),
        }
        .encode_to_vec();
        let member = |id, role| Member {
            encrypted_id: zkgroup::serialize(&secret.encrypt_service_id(ServiceId::Aci(aci(id)))),
            role,
            joined_revision: 2,
        };
        let group = Group {
            public_key: zkgroup::serialize(&secret.get_public_params()),
            encrypted_title: secret.encrypt_blob_with_padding([6; 32], &title, 16),
            encrypted_timer: secret.encrypt_blob_with_padding([7; 32], &timer, 16),
            revision: 4,
            members: vec![member(2, 2), member(3, 1)],
            announcements_only: false,
            terminated: false,
            ..Default::default()
        };
        let bytes = GroupResponse { group: Some(group) }.encode_to_vec();
        let snapshot = decode_snapshot(&key, &bytes).unwrap();
        assert_eq!(snapshot.group_id, secret.get_group_identifier());
        assert_eq!(snapshot.title, "Synthetic group");
        assert_eq!(snapshot.members.len(), 2);
        assert!(!snapshot.creation_policy_matches);
        let mut exact = GroupResponse::decode(bytes.as_slice()).unwrap();
        exact.group.as_mut().unwrap().access_control = Some(AccessControl {
            attributes: 2, members: 2, add_from_invite_link: 4, member_label: 2,
        });
        assert!(decode_snapshot(&key, &exact.encode_to_vec()).unwrap().creation_policy_matches);
        exact.group.as_mut().unwrap().pending_profile_keys.push(vec![1]);
        assert!(!decode_snapshot(&key, &exact.encode_to_vec()).unwrap().creation_policy_matches);
        exact.group.as_mut().unwrap().pending_profile_keys.clear();
        exact.group.as_mut().unwrap().access_control.as_mut().unwrap().add_from_invite_link = 1;
        assert!(!decode_snapshot(&key, &exact.encode_to_vec()).unwrap().creation_policy_matches);
        assert!(
            snapshot
                .members
                .iter()
                .any(|member| member.service_id == ServiceId::Aci(aci(2)) && member.administrator)
        );
        assert!(decode_snapshot(&[9; 32], &bytes).is_err());
        let mut changed = GroupResponse::decode(bytes.as_slice()).unwrap();
        changed.group.as_mut().unwrap().encrypted_title[0] ^= 1;
        assert!(decode_snapshot(&key, &changed.encode_to_vec()).is_err());
        let mut duplicate = GroupResponse::decode(bytes.as_slice()).unwrap();
        duplicate.group.as_mut().unwrap().members.push(member(2, 1));
        assert!(decode_snapshot(&key, &duplicate.encode_to_vec()).is_err());
    }
}
